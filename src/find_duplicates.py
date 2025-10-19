#!/usr/bin/env python3
import argparse
import hashlib
import os
import queue
import sqlite3
import threading
import sys
import subprocess
from collections import defaultdict
from typing import Dict, List, Optional, Tuple

import tkinter as tk
from tkinter import filedialog, messagebox
from tkinter import ttk
import logging

# 配置日志到运行目录下文件，便于问题排查
logging.basicConfig(
    filename=os.path.join(os.getcwd(), "duplicate_finder.log"),
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)

BUFFER_SIZE = 1024 * 1024  # 1 MiB
MIN_DISPLAY_SIZE_BYTES = 5 * 1024 * 1024  # 5 MiB

# -----------------------
# 缓存数据库相关函数
# -----------------------

def init_cache(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, check_same_thread=False)
    # 性能优化：使用 WAL、较低同步设置和内存临时存储以加速大量写入
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA temp_store=MEMORY;")
    except Exception:
        # 如果某些 SQLite 构建不支持这些 PRAGMA，也不要阻止程序运行
        logging.exception("初始化缓存时发生异常")
        pass
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS file_hashes (
            path TEXT PRIMARY KEY,
            size INTEGER NOT NULL,
            mtime REAL NOT NULL,
            algo TEXT NOT NULL,
            hash TEXT NOT NULL
        )
        """
    )
    # 目录缓存：记录目录扫描时的文件数量和目录 mtime，用于判断目录是否变更
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS dir_cache (
            path TEXT PRIMARY KEY,
            file_count INTEGER NOT NULL,
            dir_mtime REAL NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def get_cached_hash(
    conn: sqlite3.Connection,
    path: str,
    size: int,
    mtime: float,
    algo: str,
) -> Optional[str]:
    cursor = conn.execute(
        """
        SELECT hash FROM file_hashes
        WHERE path = ? AND size = ? AND mtime = ? AND algo = ?
        """,
        (path, size, mtime, algo),
    )
    row = cursor.fetchone()
    return row[0] if row else None


def update_cache(
    conn: sqlite3.Connection,
    path: str,
    size: int,
    mtime: float,
    algo: str,
    file_hash: str,
) -> None:
    conn.execute(
        """
        INSERT INTO file_hashes (path, size, mtime, algo, hash)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(path) DO UPDATE SET
            size = excluded.size,
            mtime = excluded.mtime,
            algo = excluded.algo,
            hash = excluded.hash
        """,
        (path, size, mtime, algo, file_hash),
    )
    conn.commit()


def hash_file(path: str, algo: str = "md5") -> str:
    hasher = hashlib.new(algo)
    with open(path, "rb") as f:
        while True:
            chunk = f.read(BUFFER_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


# -----------------------
# 后台扫描线程
# -----------------------

def scan_worker(
    root_path: str,
    algo: str,
    cache_path: str,
    message_queue: queue.Queue,
) -> None:
    try:
        conn = init_cache(cache_path)
    except Exception as error:
        message_queue.put(("error", f"初始化缓存失败: {error}"))
        return

    # 为了避免对每个文件执行单次 SELECT，我们先把数据库中与 root_path 相关的缓存预取到内存
    # key -> (size, mtime, algo, hash)
    cached_index: Dict[str, Tuple[int, float, str, str]] = {}
    try:
        prefix = os.path.abspath(root_path) + os.sep
        cursor = conn.execute(
            "SELECT path, size, mtime, algo, hash FROM file_hashes WHERE path LIKE ?",
            (prefix + '%',),
        )
        for row in cursor:
            p, s, m, a, h = row
            cached_index[p] = (s, m, a, h)
    except Exception as exc:
        # 如果按前缀查询失败（某些路径长度/编码等问题），退回到不预取的模式
        logging.exception("预取缓存时发生异常")
        try:
            message_queue.put(("log", f"预取缓存时发生异常: {exc}"))
        except Exception:
            pass
        cached_index = {}

    duplicates: Dict[Tuple[str, int], List[str]] = defaultdict(list)
    # 防止相同绝对路径被重复加入（例如预取缓存项与后续文件遍历出现重叠）
    # 使用归一化路径（abs + normpath + normcase）进行去重比较
    seen_paths = set()
    def _norm_path(p: str) -> str:
        try:
            return os.path.normcase(os.path.normpath(os.path.abspath(p)))
        except Exception:
            return p

    try:
        for dirpath, _, filenames in os.walk(root_path):
            # 计算目录签名：文件数量与目录的 mtime
            try:
                dir_mtime = os.path.getmtime(dirpath)
                file_count = len(filenames)
            except Exception as exc:
                dir_mtime = 0
                logging.exception("获取目录时间失败: %s", dirpath)
                try:
                    message_queue.put(("log", f"获取目录时间失败: {dirpath} ({exc})"))
                except Exception:
                    pass
                file_count = len(filenames)

            try:
                cursor = conn.execute(
                    "SELECT file_count, dir_mtime FROM dir_cache WHERE path = ?",
                    (dirpath,),
                )
                row = cursor.fetchone()
                if row and row[0] == file_count and abs(row[1] - dir_mtime) < 1e-6:
                    # 目录未变更：不要完全跳过——应把数据库里已缓存的该目录下的文件也纳入重复检测
                    message_queue.put(("log", f"目录未变更，使用缓存数据: {dirpath}"))
                    try:
                        # cached_index 以绝对路径为 key，目录下文件的前缀为 dirpath + os.sep
                        prefix = os.path.abspath(dirpath) + os.sep
                        for p, (s, m, a, h) in list(cached_index.items()):
                            if p.startswith(prefix):
                                # 只把满足最小展示大小及有 hash 的缓存项考虑进 duplicates
                                try:
                                    if s >= MIN_DISPLAY_SIZE_BYTES and h:
                                        pn = _norm_path(p)
                                        if pn not in seen_paths:
                                            duplicates[(h, s)].append(p)
                                            seen_paths.add(pn)
                                except Exception:
                                    # 防御性忽略单条缓存问题
                                    logging.exception("处理缓存条目失败: %s", p)
                    except Exception:
                        logging.exception("从内存缓存恢复目录数据失败: %s", dirpath)
                    # 跳过对该目录下文件的磁盘重新计算（避免重复哈希），继续遍历其他目录
                    continue
            except Exception as exc:
                # 若查询失败，按正常流程处理目录
                logging.exception("查询 dir_cache 失败: %s", dirpath)
                try:
                    message_queue.put(("log", f"查询 dir_cache 失败: {dirpath} ({exc})"))
                except Exception:
                    pass
                pass

            for name in filenames:
                abs_path = os.path.join(dirpath, name)

                try:
                    file_size = os.path.getsize(abs_path)
                    file_mtime = os.path.getmtime(abs_path)

                    # 尝试从预取的内存缓存中命中
                    cached_entry = cached_index.get(abs_path)
                    if cached_entry and cached_entry[0] == file_size and cached_entry[1] == file_mtime and cached_entry[2] == algo:
                        message_queue.put(("log", f"命中缓存(内存): {abs_path}"))
                        file_hash = cached_entry[3]
                    else:
                        # 若内存缓存未命中，尝试单条查询数据库作为回退（可能因为路径未在预取集中）
                        cached_hash = get_cached_hash(
                            conn, abs_path, file_size, file_mtime, algo
                        )
                        if cached_hash:
                            message_queue.put(("log", f"命中缓存(DB): {abs_path}"))
                            file_hash = cached_hash
                        else:
                            message_queue.put(("log", f"正在处理: {abs_path}"))
                            file_hash = hash_file(abs_path, algo)
                            update_cache(
                                conn,
                                abs_path,
                                file_size,
                                file_mtime,
                                algo,
                                file_hash,
                            )
                            # 维护内存缓存的一致性以便后续命中
                            try:
                                cached_index[abs_path] = (file_size, file_mtime, algo, file_hash)
                            except Exception as exc:
                                logging.exception("维护内存缓存失败: %s", abs_path)
                                try:
                                    message_queue.put(("log", f"维护内存缓存失败: {abs_path} ({exc})"))
                                except Exception:
                                    pass

                    # 只有当路径之前未被加入结果时才添加（使用归一化路径比较）
                    pn = _norm_path(abs_path)
                    if pn not in seen_paths:
                        duplicates[(file_hash, file_size)].append(abs_path)
                        seen_paths.add(pn)

                except (PermissionError, FileNotFoundError, OSError) as exc:
                    message_queue.put(
                        ("log", f"跳过文件: {abs_path} (原因: {exc})")
                    )

    # 扫描结束后，更新已经处理过目录的缓存（这将覆盖未处理目录的旧记录）
        try:
            for dirpath, _, filenames in os.walk(root_path):
                try:
                    dir_mtime = os.path.getmtime(dirpath)
                    file_count = len(filenames)
                except Exception:
                    dir_mtime = 0
                    logging.exception("获取目录时间失败: %s", dirpath)
                    message_queue.put(("log", f"获取目录时间失败: {dirpath}"))
                    file_count = len(filenames)
                conn.execute(
                    "INSERT INTO dir_cache (path, file_count, dir_mtime) VALUES (?, ?, ?)"
                    " ON CONFLICT(path) DO UPDATE SET file_count=excluded.file_count, dir_mtime=excluded.dir_mtime",
                    (dirpath, file_count, dir_mtime),
                )
            conn.commit()
        except Exception as exc:
            # 忽略目录缓存更新失败，但记录以便排查
            logging.exception("更新 dir_cache 失败")
            try:
                message_queue.put(("log", f"更新 dir_cache 失败: {exc}"))
            except Exception:
                pass
            pass
        message_queue.put(("result", duplicates))

        # 在发送结果后关闭数据库连接（之前的 conn.close() 放在这里会导致后续使用已关闭的连接）
        try:
            conn.close()
        except Exception:
            logging.exception("关闭数据库连接失败")

    except Exception as error:
        logging.exception("扫描时发生未处理异常")
        try:
            message_queue.put(("error", f"扫描失败: {error}"))
        except Exception:
            pass
        # 尝试在异常路径也关闭连接（若存在且未关闭）
        try:
            if 'conn' in locals():
                conn.close()
        except Exception:
            logging.exception("关闭数据库连接(异常路径)失败")
    finally:
        message_queue.put(("done", None))


# -----------------------
# GUI 部分
# -----------------------

class DuplicateFinderApp:
    def __init__(self, master: tk.Tk) -> None:
        self.master = master
        self.master.title("重复文件查找 (带缓存)")
        self.master.geometry("900x600")

        self.path_var = tk.StringVar()
        self.cache_var = tk.StringVar(
            value=os.path.join(os.getcwd(), "hash_cache.sqlite3")
        )
        self.algo_var = tk.StringVar(value="md5")

        self.message_queue: "queue.Queue[Tuple[str, object]]" = queue.Queue()
        self.worker_thread: Optional[threading.Thread] = None
        self.scanning = False

        self._build_ui()
        self.master.protocol("WM_DELETE_WINDOW", self.on_close)
        # 定期处理后台线程发来的消息
        self.master.after(200, self.process_queue)

    def _build_ui(self) -> None:
        frame_top = ttk.Frame(self.master, padding=10)
        frame_top.pack(fill=tk.X)

        ttk.Label(frame_top, text="目标路径:").grid(row=0, column=0, sticky=tk.W)
        entry_path = ttk.Entry(
            frame_top, textvariable=self.path_var, width=70
        )
        entry_path.grid(row=0, column=1, padx=5, pady=2, sticky=tk.W)

        ttk.Button(
            frame_top, text="选择目录", command=self.choose_directory
        ).grid(row=0, column=2, padx=5, pady=2)

        ttk.Label(frame_top, text="缓存文件:").grid(row=1, column=0, sticky=tk.W)
        entry_cache = ttk.Entry(
            frame_top, textvariable=self.cache_var, width=70
        )
        entry_cache.grid(row=1, column=1, padx=5, pady=2, sticky=tk.W)

        ttk.Button(
            frame_top, text="选择缓存文件",
            command=self.choose_cache_file
        ).grid(row=1, column=2, padx=5, pady=2)

        ttk.Label(frame_top, text="哈希算法:").grid(row=2, column=0, sticky=tk.W)
        algo_combo = ttk.Combobox(
            frame_top,
            textvariable=self.algo_var,
            width=15,
            values=sorted(hashlib.algorithms_available),
            state="readonly",
        )
        algo_combo.grid(row=2, column=1, sticky=tk.W)
        algo_combo.set("md5")

        self.start_button = ttk.Button(
            frame_top, text="开始扫描", command=self.start_scan
        )
        self.start_button.grid(row=2, column=2, padx=5, pady=2)

        # 日志窗口
        frame_log = ttk.LabelFrame(self.master, text="进度日志", padding=10)
        frame_log.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        self.log_text = tk.Text(
            frame_log, height=10, wrap=tk.NONE, state=tk.DISABLED
        )

        # 把滚动条作为与文本同级的子控件放入 frame_log，先放滚动条再放文本
        scrollbar_y = ttk.Scrollbar(
            frame_log, orient=tk.VERTICAL, command=self.log_text.yview
        )
        scrollbar_y.pack(side=tk.RIGHT, fill=tk.Y)
        self.log_text.configure(yscrollcommand=scrollbar_y.set)
        self.log_text.pack(fill=tk.BOTH, expand=True, side=tk.LEFT)

        # 结果窗口
        frame_result = ttk.LabelFrame(self.master, text="重复文件", padding=10)
        frame_result.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))

        # 改为按组号列出：每条路径单独一行，同组使用相同组号，便于识别重复关系
        columns = ("group", "hash", "size", "path")
        self.tree = ttk.Treeview(
            frame_result, columns=columns, show="headings", height=12
        )
        self.tree.heading("group", text="组号")
        self.tree.heading("hash", text="哈希值")
        self.tree.heading("size", text="大小 (MB)")
        self.tree.heading("path", text="文件路径")
        self.tree.column("group", width=60, anchor=tk.CENTER)
        self.tree.column("hash", width=280, anchor=tk.W)
        self.tree.column("size", width=120, anchor=tk.W)
        self.tree.column("path", width=600, anchor=tk.W)
        # 将滚动条放到结果 frame 的右侧，再把 Treeview 放在其左侧，这样滚动条会正确贴在右边
        scrollbar_tree = ttk.Scrollbar(
            frame_result, orient=tk.VERTICAL, command=self.tree.yview
        )
        scrollbar_tree.pack(side=tk.RIGHT, fill=tk.Y)
        self.tree.configure(yscrollcommand=scrollbar_tree.set)
        self.tree.pack(fill=tk.BOTH, expand=True, side=tk.LEFT)

        # 右键菜单：在资源管理器中打开所在目录
        self.tree_menu = tk.Menu(self.master, tearoff=0)
        self.tree_menu.add_command(
            label="在资源管理器中打开所在目录",
            command=self.open_selected_in_explorer,
        )
        # 绑定右键（Windows/Mac/Linux 事件差异）
        self.tree.bind("<Button-3>", self._on_tree_right_click)

    def choose_directory(self) -> None:
        directory = filedialog.askdirectory()
        if directory:
            self.path_var.set(directory)

    def choose_cache_file(self) -> None:
        cache_file = filedialog.asksaveasfilename(
            defaultextension=".sqlite3",
            filetypes=[("SQLite 数据库", "*.sqlite3"), ("全部文件", "*.*")],
            initialfile="hash_cache.sqlite3",
        )
        if cache_file:
            self.cache_var.set(cache_file)

    def start_scan(self) -> None:
        if self.scanning:
            messagebox.showinfo("提示", "正在扫描，请稍候……")
            return

        path = self.path_var.get().strip()
        cache_path = self.cache_var.get().strip()
        algo = self.algo_var.get().strip().lower()

        if not path:
            messagebox.showerror("错误", "请先选择扫描路径。")
            return

        if not os.path.isdir(path):
            messagebox.showerror("错误", f"路径不存在或不是目录: {path}")
            return

        if not cache_path:
            messagebox.showerror("错误", "请指定缓存数据库文件。")
            return

        self.clear_log()
        self.clear_results()

        self.scanning = True
        self.start_button.config(state=tk.DISABLED)
        self.write_log(
            f"开始扫描: {path}\n哈希算法: {algo}\n缓存文件: {cache_path}\n"
        )

        self.worker_thread = threading.Thread(
            target=scan_worker,
            args=(os.path.abspath(path), algo, os.path.abspath(cache_path), self.message_queue),
            daemon=True,
        )
        self.worker_thread.start()

    def process_queue(self) -> None:
        # 为了避免在消息过多时阻塞主线程（导致界面假死），每次最多处理一定数量的消息
        MAX_MESSAGES_PER_TICK = 100
        try:
            processed = 0
            while processed < MAX_MESSAGES_PER_TICK:
                message_type, payload = self.message_queue.get_nowait()
                if message_type == "log":
                    self.write_log(payload)
                elif message_type == "result":
                    # 结果可能包含大量条目，display_results 已经采取分批插入策略
                    self.display_results(payload)
                elif message_type == "error":
                    messagebox.showerror("错误", payload)
                    self.write_log(payload)
                elif message_type == "done":
                    self.scanning = False
                    self.start_button.config(state=tk.NORMAL)
                processed += 1
        except queue.Empty:
            pass
        finally:
            # 继续定期处理剩余消息
            self.master.after(200, self.process_queue)

    def clear_log(self) -> None:
        self.log_text.config(state=tk.NORMAL)
        self.log_text.delete("1.0", tk.END)
        self.log_text.config(state=tk.DISABLED)

    def write_log(self, message: str) -> None:
        self.log_text.config(state=tk.NORMAL)
        self.log_text.insert(tk.END, message + "\n")
        self.log_text.see(tk.END)
        self.log_text.config(state=tk.DISABLED)

    def clear_results(self) -> None:
        for item in self.tree.get_children():
            self.tree.delete(item)

    def display_results(
        self,
        duplicates: Dict[Tuple[str, int], List[str]],
    ) -> None:
        # 只保留至少有两个以上路径且大小 >= MIN_DISPLAY_SIZE_BYTES 的重复组
        duplicate_groups = [
            (file_hash, size, paths)
            for (file_hash, size), paths in duplicates.items()
            if len(paths) > 1 and size >= MIN_DISPLAY_SIZE_BYTES
        ]

        if not duplicate_groups:
            self.write_log("扫描完成，未发现重复文件。")
            return

        self.write_log(f"扫描完成，共发现 {len(duplicate_groups)} 组重复文件。\n")

        # 将每个重复组的每条路径单独一行，使用相同组号（从1开始）
        rows = []  # type: List[Tuple]
        for idx, (file_hash, size, paths) in enumerate(duplicate_groups, start=1):
            # size 是字节，转换为 MB（浮点），但仅在 >=1MB 时显示，保留两位小数
            size_mb = size / (1024 * 1024)
            size_display = f"{size_mb:.2f}" if size_mb >= 1.0 else ""
            for p in paths:
                rows.append((idx, file_hash, size_display, p))

        # 先清空旧结果，再分批插入新结果，避免一次性插入大量条目阻塞 UI
        self.clear_results()
        if rows:
            self._insert_results_chunked(rows)

    def _insert_results_chunked(self, rows: List[Tuple], chunk_size: int = 200, delay_ms: int = 50) -> None:
        """分批将 rows 插入到 Treeview 中，每次插入 chunk_size 条，然后用 after 安排下一批。

        rows: list of tuples, 每项对应 Treeview 的 values。
        """
        total = len(rows)

        def insert_chunk(start: int = 0) -> None:
            end = min(start + chunk_size, total)
            for r in rows[start:end]:
                self.tree.insert("", tk.END, values=r)
            if end < total:
                # 安排下一批插入，让出主线程以保持 UI 响应
                self.master.after(delay_ms, lambda: insert_chunk(end))

        insert_chunk(0)

    def _on_tree_right_click(self, event: tk.Event) -> None:
        # 选中右键下的行
        region = self.tree.identify("region", event.x, event.y)
        if region != "cell" and region != "tree":
            return
        row_id = self.tree.identify_row(event.y)
        if not row_id:
            return
        # 先选中该行——方便后续操作
        self.tree.selection_set(row_id)
        try:
            self.tree_menu.tk_popup(event.x_root, event.y_root)
        finally:
            self.tree_menu.grab_release()

    def open_selected_in_explorer(self) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        # 只处理第一个选中项
        item = sel[0]
        values = self.tree.item(item, "values")
        if not values or len(values) < 4:
            return
        file_path = values[3]
        if not os.path.exists(file_path):
            messagebox.showerror("错误", f"文件不存在: {file_path}")
            return

        try:
            if os.name == "nt":
                # Windows：打开资源管理器并选中文件
                # 使用 explorer /select,<path>
                os.startfile(os.path.dirname(file_path))
            else:
                # macOS 或 Linux：尝试使用通用命令
                if sys.platform == "darwin":
                    # macOS
                    subprocess.run(["open", "-R", file_path])
                else:
                    # Linux：尝试使用 xdg-open 打开目录
                    subprocess.run(["xdg-open", os.path.dirname(file_path)])
        except Exception as exc:
            messagebox.showerror("错误", f"无法打开目录: {exc}")

    def on_close(self) -> None:
        if self.scanning and self.worker_thread and self.worker_thread.is_alive():
            if not messagebox.askokcancel(
                "确认",
                "扫描仍在进行，确认要退出吗？",
            ):
                return
        self.master.destroy()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="启动重复文件查找 GUI 工具"
    )
    parser.add_argument(
        "--path",
        help="可选：启动时自动填充的目标路径",
    )
    parser.add_argument(
        "--cache",
        help="可选：启动时自动填充的缓存数据库路径",
    )
    parser.add_argument(
        "--algo",
        default="md5",
        help="可选：启动时默认的哈希算法（默认为 md5）",
    )
    args = parser.parse_args()

    root = tk.Tk()
    app = DuplicateFinderApp(root)

    if args.path:
        app.path_var.set(args.path)
    if args.cache:
        app.cache_var.set(args.cache)
    if args.algo:
        algo_lower = args.algo.lower()
        if algo_lower in hashlib.algorithms_available:
            app.algo_var.set(algo_lower)

    root.mainloop()


if __name__ == "__main__":
    main()