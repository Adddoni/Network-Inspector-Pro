import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import threading
import socket
import subprocess
import sys
import ipaddress
import concurrent.futures
import os
try:
    import whois
except ImportError:
    whois = None
try:
    import dns.resolver
except ImportError:
    dns = None
try:
    import requests
except ImportError:
    requests = None
try:
    import psutil
except ImportError:
    psutil = None

from PIL import Image, ImageDraw, ImageTk, ImageFont

def is_system_process(proc_name, pid):
    if not proc_name:
        return True
    system_names = {'system', 'svchost.exe', 'lsass.exe', 'csrss.exe', 'winlogon.exe',
                    'services.exe', 'smss.exe', 'spoolsv.exe', 'wininit.exe',
                    'System', 'kernel_task', 'launchd', 'WindowServer'}
    if proc_name.lower() in system_names:
        return True
    if sys.platform != 'win32' and pid is not None and pid < 1000:
        return True
    return False

def extract_ip(address):
    if not address:
        return ""
    if ']:' in address:
        return address.split(']:')[0] + ']'
    elif ':' in address and address.count(':') == 1:
        return address.split(':')[0]
    return address

def resolve_target(target):
    ips = {"ipv4": None, "ipv6": None}
    try:
        ips["ipv4"] = socket.gethostbyname(target)
    except:
        pass
    try:
        info = socket.getaddrinfo(target, None, socket.AF_INET6)
        ips["ipv6"] = info[0][4][0] if info else None
    except:
        pass
    if ips["ipv4"] is None and ips["ipv6"] is None:
        try:
            ipaddress.ip_address(target)
            if ":" in target:
                ips["ipv6"] = target
            else:
                ips["ipv4"] = target
        except:
            pass
    return ips

def get_whois_info(domain_or_ip):
    if not whois: return None
    try:
        w = whois.whois(domain_or_ip)
        return {
            "registrar": w.registrar,
            "creation_date": w.creation_date,
            "expiration_date": w.expiration_date,
            "name_servers": w.name_servers,
            "country": w.country,
            "org": w.org
        }
    except:
        return None

def get_geo_info(ip):
    if not requests: return None
    try:
        resp = requests.get(f"http://ip-api.com/json/{ip}?fields=66846719", timeout=5)
        if resp.status_code == 200:
            data = resp.json()
            if data.get("status") == "success":
                return {
                    "country": data.get("country"),
                    "region": data.get("regionName"),
                    "city": data.get("city"),
                    "isp": data.get("isp"),
                    "org": data.get("org"),
                    "as": data.get("as")
                }
    except:
        pass
    return None

def get_dns_records(domain):
    if not dns: return {}
    records = {}
    for rtype in ["A", "AAAA", "MX", "NS", "TXT"]:
        try:
            answers = dns.resolver.resolve(domain, rtype)
            records[rtype] = [str(a) for a in answers]
        except:
            records[rtype] = []
    return records

def ping_host(ip, count=3):
    param = "-n" if sys.platform.lower() == "win32" else "-c"
    cmd = ["ping", param, str(count), ip]
    try:
        output = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, universal_newlines=True)
        if "ttl=" in output.lower() or "time=" in output.lower():
            times = []
            for line in output.splitlines():
                if "time=" in line.lower():
                    parts = line.split("time=")
                    if len(parts) > 1:
                        t = parts[1].split()[0].replace("ms", "")
                        try:
                            times.append(float(t))
                        except:
                            pass
            if times:
                return round(sum(times)/len(times), 2)
    except:
        pass
    return None

def traceroute(ip, max_hops=15):
    cmd = ["tracert" if sys.platform.lower() == "win32" else "traceroute", "-m", str(max_hops), ip]
    try:
        output = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, universal_newlines=True, timeout=30)
        return output
    except Exception as e:
        return f"Ошибка traceroute: {e}"

def scan_tcp_port(ip, port, timeout=1.0):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            return port if result == 0 else None
    except:
        return None

def scan_udp_port(ip, port, timeout=1.0):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(b"", (ip, port))
        try:
            data, _ = sock.recvfrom(1024)
            return port
        except socket.timeout:
            return None
        except socket.error:
            return None
        finally:
            sock.close()
    except:
        return None

def scan_ports(ip, ports, scan_udp=False, max_workers=100, progress_callback=None):
    open_tcp = []
    total = len(ports)
    completed = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(scan_tcp_port, ip, port): port for port in ports}
        for future in concurrent.futures.as_completed(futures):
            port = futures[future]
            try:
                result = future.result()
                if result:
                    open_tcp.append(result)
            except:
                pass
            completed += 1
            if progress_callback:
                progress_callback(completed, total)
    open_udp = []
    if scan_udp:
        total_udp = len(ports)
        completed_udp = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers//2) as executor:
            futures = {executor.submit(scan_udp_port, ip, port): port for port in ports}
            for future in concurrent.futures.as_completed(futures):
                port = futures[future]
                try:
                    result = future.result()
                    if result:
                        open_udp.append(result)
                except:
                    pass
                completed_udp += 1
                if progress_callback:
                    progress_callback(completed + completed_udp, total + total_udp)
    return open_tcp, open_udp

def get_local_network():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
    except:
        local_ip = "127.0.0.1"
    return ipaddress.ip_network(f"{local_ip}/24", strict=False)

def scan_local_network(scan_ports_flag=False, full_ports=False, progress_callback=None):
    network = get_local_network()
    hosts = list(network.hosts())
    active_hosts = []
    total = len(hosts)
    completed = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
        futures = {executor.submit(ping_host, str(ip), 1): ip for ip in hosts}
        for future in concurrent.futures.as_completed(futures):
            ip = futures[future]
            try:
                if future.result() is not None:
                    active_hosts.append(str(ip))
            except:
                pass
            completed += 1
            if progress_callback:
                progress_callback(completed, total)
    result = f"Сеть: {network}\nАктивных хостов: {len(active_hosts)}\n"
    if active_hosts:
        result += "Обнаруженные хосты:\n" + "\n".join(active_hosts) + "\n"
        if scan_ports_flag:
            ports = range(1, 1025) if full_ports else [21,22,23,25,53,80,443,445,3389,8080]
            for host in active_hosts:
                tcp_open, _ = scan_ports(host, ports, scan_udp=False)
                result += f"\n{host} TCP открытые порты: {tcp_open if tcp_open else 'нет'}\n"
    return result

def get_process_details(pid):
    """Возвращает (имя процесса, путь к exe, иконку) для PID."""
    if not pid:
        return ("", "", "?")
    try:
        proc = psutil.Process(pid)
        try:
            exe_path = proc.exe()
            name = os.path.basename(exe_path)
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            exe_path = ""
            name = proc.name() or "?"
        icon = "📁"
        return (name, exe_path, icon)
    except:
        return ("?", "", "?")

def get_local_connections():
    if not psutil:
        return []
    connections = []
    for conn in psutil.net_connections(kind='inet'):
        laddr = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else ""
        raddr = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else ""
        status = conn.status
        pid = conn.pid
        proc_name, exe_path, _ = get_process_details(pid)
        if conn.type == socket.SOCK_STREAM:
            icon = "🔵" if status == "ESTABLISHED" else "⚪"
        else:
            icon = "🟢"
        connections.append({
            "type": "TCP" if conn.type == socket.SOCK_STREAM else "UDP",
            "local": laddr,
            "remote": raddr,
            "status": status,
            "pid": pid,
            "process": proc_name,
            "exe_path": exe_path,
            "icon": icon
        })
    return connections

class NetInfoApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Network Inspector Pro")
        self.root.geometry("1200x820")
        self.root.configure(bg="#0f0f0f")

        try:
            self.root.attributes('-alpha', 0.97)
        except:
            pass

        self.set_icon()
        self.setup_styles()

        self.running = False
        self.all_connections = []
        self.auto_refresh = tk.BooleanVar(value=False)
        self.refresh_interval = 5000
        self.after_id = None

        main_frame = ttk.Frame(root, padding="10")
        main_frame.pack(fill=tk.BOTH, expand=True)

        title_label = tk.Label(main_frame, text="NETWORK INSPECTOR PRO",
                               font=("Segoe UI", 18, "bold"),
                               bg="#0f0f0f", fg="#ffffff")
        title_label.pack(pady=(0, 15))

        self.status_var = tk.StringVar(value="Готов")
        self.progress = ttk.Progressbar(main_frame, orient=tk.HORIZONTAL, length=200, mode='determinate')
        self.notebook = ttk.Notebook(main_frame)
        self.notebook.pack(fill=tk.BOTH, expand=True)
        self.target_tab = ttk.Frame(self.notebook)
        self.notebook.add(self.target_tab, text=" 🔍 Анализ цели ")
        self.local_tab = ttk.Frame(self.notebook)
        self.notebook.add(self.local_tab, text=" 🏠 Локальная сеть ")
        self.conn_tab = ttk.Frame(self.notebook)
        self.notebook.add(self.conn_tab, text=" 📡 Мои соединения ")

        self.build_target_tab()
        self.build_local_tab()
        self.build_connections_tab()

        status_frame = ttk.Frame(main_frame)
        status_frame.pack(fill=tk.X, pady=(10, 0))
        self.status_label = ttk.Label(status_frame, textvariable=self.status_var,
                                      anchor=tk.W, font=("Segoe UI", 9))
        self.status_label.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.progress.pack(side=tk.RIGHT, padx=(10, 0))
        self.root.after(100, self.refresh_connections)

    def set_icon(self):
        try:
            img = Image.new('RGBA', (64, 64), color=(30,30,30,0))
            draw = ImageDraw.Draw(img)
            draw.ellipse((4, 4, 60, 60), fill="#3a3a3a", outline="#888888", width=2)
            try:
                font = ImageFont.truetype("arial.ttf", 14)
            except:
                font = ImageFont.load_default()
            draw.text((12, 22), "NET", fill="#e0e0e0", font=font)
            photo = ImageTk.PhotoImage(img)
            self.root.iconphoto(False, photo)
            self.icon_image = photo
        except:
            pass

    def setup_styles(self):
        self.style = ttk.Style()
        self.style.theme_use("clam")
        bg = "#0f0f0f"
        fg = "#e0e0e0"
        self.style.configure("TNotebook", background=bg, borderwidth=0)
        self.style.configure("TNotebook.Tab", background="#1e1e1e", foreground=fg,
                             padding=[12, 6], font=("Segoe UI", 10))
        self.style.map("TNotebook.Tab",
                       background=[("selected", "#2d2d2d"), ("active", "#3a3a3a")])
        self.style.configure("TFrame", background=bg)
        self.style.configure("TLabel", background=bg, foreground=fg, font=("Segoe UI", 10))
        self.style.configure("TButton", background="#2a2a2a", foreground="white",
                             borderwidth=1, focusthickness=0, font=("Segoe UI", 10))
        self.style.map("TButton",
                       background=[("active", "#4a4a4a"), ("pressed", "#1a1a1a")])
        self.style.configure("TCheckbutton", background=bg, foreground=fg)
        self.style.configure("TEntry", fieldbackground="#2b2b2b", foreground=fg, insertcolor=fg)
        self.style.configure("TProgressbar", background="#4a4a4a", troughcolor="#1e1e1e")
        self.style.configure("Treeview", background="#151515", foreground="#e0e0e0",
                             fieldbackground="#151515", font=("Segoe UI", 9))
        self.style.configure("Treeview.Heading", background="#252525", foreground="white",
                             font=("Segoe UI", 9, "bold"))
        self.style.map("Treeview",
                       background=[("selected", "#3a6ea5")],
                       foreground=[("selected", "white")])

    def build_target_tab(self):
        control_frame = ttk.Frame(self.target_tab)
        control_frame.pack(fill=tk.X, pady=(10, 5))

        ttk.Label(control_frame, text="Цель:").pack(side=tk.LEFT, padx=(0,5))
        self.target_entry = ttk.Entry(control_frame, width=35, font=("Segoe UI", 11))
        self.target_entry.pack(side=tk.LEFT, padx=(0,10))
        self.target_entry.bind("<Return>", lambda e: self.start_analysis())

        self.paste_btn = ttk.Button(control_frame, text="📋 Вставить", command=self.paste_target)
        self.paste_btn.pack(side=tk.LEFT, padx=5)

        self.analyze_btn = ttk.Button(control_frame, text="Анализировать",
                                      command=self.start_analysis)
        self.analyze_btn.pack(side=tk.LEFT, padx=5)

        self.full_ports_var = tk.BooleanVar(value=False)
        self.full_check = ttk.Checkbutton(control_frame, text="Полный скан (1-1024)",
                                          variable=self.full_ports_var)
        self.full_check.pack(side=tk.LEFT, padx=10)

        self.udp_var = tk.BooleanVar(value=False)
        self.udp_check = ttk.Checkbutton(control_frame, text="UDP сканирование",
                                         variable=self.udp_var)
        self.udp_check.pack(side=tk.LEFT, padx=5)

        self.target_output = scrolledtext.ScrolledText(
            self.target_tab, wrap=tk.WORD, bg="#151515", fg="#e0e0e0",
            insertbackground="white", font=("Consolas", 10), relief=tk.FLAT, borderwidth=2
        )
        self.target_output.pack(fill=tk.BOTH, expand=True, pady=(10,0))

    def paste_target(self):
        try:
            clipboard = self.root.clipboard_get()
            self.target_entry.delete(0, tk.END)
            self.target_entry.insert(0, clipboard.strip())
        except:
            pass

    def build_local_tab(self):
        control_frame = ttk.Frame(self.local_tab)
        control_frame.pack(fill=tk.X, pady=(10,5))

        self.local_scan_btn = ttk.Button(control_frame, text="Сканировать локальную сеть",
                                         command=self.start_local_scan)
        self.local_scan_btn.pack(side=tk.LEFT, padx=5)

        self.local_full_var = tk.BooleanVar(value=False)
        self.local_full_check = ttk.Checkbutton(control_frame, text="Полный скан портов",
                                                variable=self.local_full_var)
        self.local_full_check.pack(side=tk.LEFT, padx=10)

        self.local_output = scrolledtext.ScrolledText(
            self.local_tab, wrap=tk.WORD, bg="#151515", fg="#e0e0e0",
            insertbackground="white", font=("Consolas", 10), relief=tk.FLAT, borderwidth=2
        )
        self.local_output.pack(fill=tk.BOTH, expand=True, pady=(10,0))

    def build_connections_tab(self):
        filter_frame = ttk.Frame(self.conn_tab)
        filter_frame.pack(fill=tk.X, pady=(10,5))

        ttk.Label(filter_frame, text="Фильтр:").pack(side=tk.LEFT, padx=(0,5))
        self.filter_entry = ttk.Entry(filter_frame, width=35)
        self.filter_entry.pack(side=tk.LEFT, padx=(0,10))
        self.filter_entry.bind("<KeyRelease>", lambda e: self.apply_connection_filter())

        self.hide_system_var = tk.BooleanVar(value=True)
        self.hide_system_check = ttk.Checkbutton(filter_frame, text="Скрывать системные",
                                                 variable=self.hide_system_var,
                                                 command=self.apply_connection_filter)
        self.hide_system_check.pack(side=tk.LEFT, padx=10)

        ttk.Label(filter_frame, text="Тип:").pack(side=tk.LEFT, padx=(10,5))
        self.filter_type_var = tk.StringVar(value="Все")
        type_combo = ttk.Combobox(filter_frame, textvariable=self.filter_type_var,
                                  values=["Все", "TCP", "UDP"], state="readonly", width=6)
        type_combo.pack(side=tk.LEFT, padx=5)
        type_combo.bind("<<ComboboxSelected>>", lambda e: self.apply_connection_filter())

        self.auto_refresh_check = ttk.Checkbutton(filter_frame, text="Автообновление",
                                                  variable=self.auto_refresh,
                                                  command=self.toggle_auto_refresh)
        self.auto_refresh_check.pack(side=tk.LEFT, padx=10)

        self.refresh_conn_btn = ttk.Button(filter_frame, text="🔄 Обновить",
                                           command=self.refresh_connections)
        self.refresh_conn_btn.pack(side=tk.RIGHT, padx=5)

        self.analyze_selected_btn = ttk.Button(filter_frame, text="🔍 Анализировать выбранное",
                                               command=self.analyze_selected_connection)
        self.analyze_selected_btn.pack(side=tk.RIGHT, padx=5)

        self.analyze_process_btn = ttk.Button(filter_frame, text="📦 Анализировать процесс",
                                              command=self.analyze_selected_process)
        self.analyze_process_btn.pack(side=tk.RIGHT, padx=5)

        tree_frame = ttk.Frame(self.conn_tab)
        tree_frame.pack(fill=tk.BOTH, expand=True, pady=(10,0))

        columns = ("icon", "type", "local", "remote", "status", "pid", "process")
        self.conn_tree = ttk.Treeview(tree_frame, columns=columns, show="headings", height=18)

        self.conn_tree.heading("icon", text="")
        self.conn_tree.heading("type", text="Тип")
        self.conn_tree.heading("local", text="Локальный адрес")
        self.conn_tree.heading("remote", text="Удаленный адрес")
        self.conn_tree.heading("status", text="Статус")
        self.conn_tree.heading("pid", text="PID")
        self.conn_tree.heading("process", text="Процесс")

        self.conn_tree.column("icon", width=30, anchor=tk.CENTER)
        self.conn_tree.column("type", width=60, anchor=tk.CENTER)
        self.conn_tree.column("local", width=180)
        self.conn_tree.column("remote", width=200)
        self.conn_tree.column("status", width=110, anchor=tk.CENTER)
        self.conn_tree.column("pid", width=70, anchor=tk.CENTER)
        self.conn_tree.column("process", width=170)

        scrollbar = ttk.Scrollbar(tree_frame, orient=tk.VERTICAL, command=self.conn_tree.yview)
        self.conn_tree.configure(yscrollcommand=scrollbar.set)

        self.conn_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        self.conn_tree.bind("<Double-1>", self.open_process_location)

    def toggle_auto_refresh(self):
        if self.auto_refresh.get():
            self.schedule_refresh()
        else:
            if self.after_id:
                self.root.after_cancel(self.after_id)
                self.after_id = None

    def schedule_refresh(self):
        self.refresh_connections()
        if self.auto_refresh.get():
            self.after_id = self.root.after(self.refresh_interval, self.schedule_refresh)

    def refresh_connections(self):
        if not psutil:
            messagebox.showwarning("Библиотека отсутствует", "psutil не установлен.")
            return
        self.set_status("Обновление списка соединений...")
        self.all_connections = get_local_connections()
        self.apply_connection_filter()
        self.set_status(f"Загружено {len(self.all_connections)} соединений")

    def apply_connection_filter(self):
        filter_text = self.filter_entry.get().lower()
        hide_system = self.hide_system_var.get()
        filter_type = self.filter_type_var.get()

        for item in self.conn_tree.get_children():
            self.conn_tree.delete(item)

        for conn in self.all_connections:
            if filter_type != "Все" and conn["type"] != filter_type:
                continue
            if hide_system and is_system_process(conn["process"], conn["pid"]):
                continue
            if filter_text:
                searchable = f"{conn['type']} {conn['local']} {conn['remote']} {conn['status']} {conn['pid']} {conn['process']}".lower()
                if filter_text not in searchable:
                    continue
            self.conn_tree.insert("", tk.END, values=(
                conn["icon"],
                conn["type"],
                conn["local"],
                conn["remote"],
                conn["status"],
                conn["pid"],
                conn["process"]
            ))

    def open_process_location(self, event):
        selected = self.conn_tree.selection()
        if not selected:
            return
        item = self.conn_tree.item(selected[0])
        values = item['values']
        pid = values[5]
        if not pid or pid == "?":
            return
        for conn in self.all_connections:
            if conn["pid"] == pid:
                exe_path = conn.get("exe_path")
                if exe_path and os.path.exists(exe_path):
                    if sys.platform == "win32":
                        subprocess.run(["explorer", "/select,", exe_path])
                    elif sys.platform == "darwin":
                        subprocess.run(["open", "-R", exe_path])
                    else:
                        subprocess.run(["xdg-open", os.path.dirname(exe_path)])
                    self.set_status(f"Открыта папка: {os.path.dirname(exe_path)}")
                else:
                    self.set_status("Не удалось найти исполняемый файл")
                break

    def analyze_selected_connection(self):
        selected = self.conn_tree.selection()
        if not selected:
            messagebox.showinfo("Информация", "Выберите соединение.")
            return
        item = self.conn_tree.item(selected[0])
        values = item['values']
        remote = values[2]
        if remote and remote not in ("0.0.0.0:0", "::"):
            addr = extract_ip(remote)
        else:
            addr = extract_ip(values[1])
        self.switch_to_analysis(addr)

    def analyze_selected_process(self):
        selected = self.conn_tree.selection()
        if not selected:
            messagebox.showinfo("Информация", "Выберите соединение.")
            return
        item = self.conn_tree.item(selected[0])
        values = item['values']
        pid = values[4]       
        process_name = values[6]
        targets = set()
        for conn in self.all_connections:
            if conn["pid"] == pid and conn["remote"] and conn["remote"] not in ("0.0.0.0:0", "::"):
                addr = extract_ip(conn["remote"])
                if addr:
                    targets.add(addr)
        if not targets:
            messagebox.showinfo("Нет удалённых адресов",
                                f"Процесс {process_name} не имеет активных удалённых соединений.")
            return
        if len(targets) == 1:
            self.switch_to_analysis(targets.pop())
        else:
            choice = tk.Toplevel(self.root)
            choice.title("Выберите адрес")
            choice.geometry("300x200")
            choice.configure(bg="#1e1e1e")
            ttk.Label(choice, text="Выберите удалённый адрес:").pack(pady=10)
            listbox = tk.Listbox(choice, bg="#151515", fg="white", selectbackground="#3a6ea5")
            listbox.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
            for t in sorted(targets):
                listbox.insert(tk.END, t)
            def on_select():
                sel = listbox.curselection()
                if sel:
                    addr = listbox.get(sel[0])
                    choice.destroy()
                    self.switch_to_analysis(addr)
            ttk.Button(choice, text="Анализировать", command=on_select).pack(pady=10)

    def switch_to_analysis(self, addr):
        self.notebook.select(self.target_tab)
        self.target_entry.delete(0, tk.END)
        self.target_entry.insert(0, addr)
        self.start_analysis()

    def log(self, widget, message):
        widget.insert(tk.END, message + "\n")
        widget.see(tk.END)
        self.root.update_idletasks()

    def set_status(self, text):
        self.status_var.set(text)
        self.root.update_idletasks()

    def set_progress(self, value, maximum):
        self.progress['maximum'] = maximum
        self.progress['value'] = value
        self.root.update_idletasks()

    def reset_progress(self):
        self.progress['value'] = 0
        self.progress['maximum'] = 100

    def disable_buttons(self):
        self.running = True
        self.analyze_btn.config(state=tk.DISABLED)
        self.local_scan_btn.config(state=tk.DISABLED)

    def enable_buttons(self):
        self.running = False
        self.analyze_btn.config(state=tk.NORMAL)
        self.local_scan_btn.config(state=tk.NORMAL)

    def start_analysis(self):
        if self.running:
            return
        target = self.target_entry.get().strip()
        if not target:
            messagebox.showwarning("Внимание", "Введите домен или IP.")
            return
        self.target_output.delete(1.0, tk.END)
        self.disable_buttons()
        self.reset_progress()
        thread = threading.Thread(target=self._analysis_thread,
                                  args=(target, self.full_ports_var.get(), self.udp_var.get()),
                                  daemon=True)
        thread.start()

    def _analysis_thread(self, target, full_ports, scan_udp):
        try:
            self.set_status(f"Анализ {target}...")
            self.log(self.target_output, f"========== Анализ цели: {target} ==========\n")
            ips = resolve_target(target)
            self.log(self.target_output, f"[*] IPv4: {ips['ipv4']}")
            self.log(self.target_output, f"[*] IPv6: {ips['ipv6']}")
            ip = ips["ipv4"] if ips["ipv4"] else (ips["ipv6"] if ips["ipv6"] else target)
            try:
                is_private = ipaddress.ip_address(ip).is_private
            except:
                is_private = False

            whois_data = get_whois_info(target if not is_private else None)
            if whois_data:
                self.log(self.target_output, "\n--- WHOIS ---")
                for k, v in whois_data.items():
                    if v:
                        self.log(self.target_output, f"{k}: {v}")
            else:
                self.log(self.target_output, "\n--- WHOIS ---\nНе удалось получить данные или IP частный.")

            if not is_private:
                geo = get_geo_info(ip)
                if geo:
                    self.log(self.target_output, "\n--- Геолокация ---")
                    for k, v in geo.items():
                        self.log(self.target_output, f"{k}: {v}")

            if not is_private and "." in target:
                self.log(self.target_output, "\n--- DNS записи ---")
                dns_records = get_dns_records(target)
                for rtype, values in dns_records.items():
                    if values:
                        self.log(self.target_output, f"{rtype}: {', '.join(values)}")

            self.log(self.target_output, "\n--- Ping ---")
            self.set_status(f"Пинг {ip}...")
            ping_result = ping_host(ip)
            if ping_result:
                self.log(self.target_output, f"Среднее время ответа: {ping_result} мс")
            else:
                self.log(self.target_output, "Хост не отвечает на ping.")

            self.log(self.target_output, "\n--- Traceroute ---")
            self.set_status(f"Трассировка до {ip}...")
            trace = traceroute(ip)
            self.log(self.target_output, trace)

            self.log(self.target_output, "\n--- Сканирование портов ---")
            ports = range(1, 1025) if full_ports else [21,22,23,25,53,80,443,445,3389,8080]
            self.set_status(f"Сканирование портов {ip}...")

            def progress_cb(completed, total):
                self.set_progress(completed, total)

            tcp_open, udp_open = scan_ports(ip, ports, scan_udp=scan_udp, progress_callback=progress_cb)
            self.log(self.target_output, f"TCP открытые порты: {tcp_open if tcp_open else 'нет'}")
            if scan_udp:
                self.log(self.target_output, f"UDP открытые порты: {udp_open if udp_open else 'нет'}")

            self.log(self.target_output, "\n[+] Анализ завершён.\n")
            self.set_status("Готово")
        except Exception as e:
            self.log(self.target_output, f"\n[!] Ошибка: {e}")
            self.set_status("Ошибка")
        finally:
            self.reset_progress()
            self.root.after(0, self.enable_buttons)

    def start_local_scan(self):
        if self.running:
            return
        self.local_output.delete(1.0, tk.END)
        self.disable_buttons()
        self.reset_progress()
        thread = threading.Thread(target=self._local_scan_thread,
                                  args=(self.local_full_var.get(),),
                                  daemon=True)
        thread.start()

    def _local_scan_thread(self, full_ports):
        try:
            self.set_status("Сканирование локальной сети...")
            self.log(self.local_output, "========== Сканирование локальной сети ==========\n")
            def progress_cb(completed, total):
                self.set_progress(completed, total)
            result = scan_local_network(scan_ports_flag=True, full_ports=full_ports,
                                        progress_callback=progress_cb)
            self.log(self.local_output, result)
            self.set_status("Сканирование завершено")
        except Exception as e:
            self.log(self.local_output, f"[!] Ошибка: {e}")
            self.set_status("Ошибка")
        finally:
            self.reset_progress()
            self.root.after(0, self.enable_buttons)

def main():
    root = tk.Tk()
    app = NetInfoApp(root)
    root.mainloop()

if __name__ == "__main__":
    main()