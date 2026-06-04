import tkinter as tk
from tkinter import ttk, scrolledtext
import subprocess
import threading
import os
import sys

SCRIPT = "./scan.sh"
BINARY = "./scanner"

BASIC_SCANS = [
    ("Ping Scan",            "ping_scan"),
    ("Scan Rapide",          "quick_scan"),
    ("Top 100 Ports",        "top100"),
    ("Top 1000 Ports",       "top1000"),
    ("Detection Version",    "version_detect"),
    ("Detection OS",         "os_detect"),
    ("Scripts Defaut",       "default_scripts"),
    ("Scan SYN",             "syn_scan"),
    ("TCP Connect",          "tcp_connect"),
    ("Sans Ping",            "no_ping"),
    ("ARP Ping",             "arp_ping"),
    ("ICMP Ping",            "icmp_ping"),
    ("TCP SYN Ping",         "tcp_syn_ping"),
    ("TCP ACK Ping",         "tcp_ack_ping"),
    ("UDP Ping",             "udp_ping"),
    ("Traceroute",           "traceroute"),
]

ADVANCED_SCANS = [
    ("Scan Complet -p-",     "full_scan"),
    ("Scan UDP",             "udp_scan"),
    ("Scan Agressif -A",     "aggressive"),
    ("Scan Vulnerabilites",  "vuln_scan"),
    ("Firewall ACK",         "firewall_scan"),
    ("Scan FIN",             "fin_scan"),
    ("Scan NULL",            "null_scan"),
    ("Scan Xmas",            "xmas_scan"),
    ("Scan Window",          "window_scan"),
    ("Scan Maimon",          "maimon_scan"),
    ("Protocoles IP",        "ip_proto_scan"),
    ("SCTP INIT",            "sctp_init"),
    ("SCTP COOKIE",          "sctp_cookie"),
    ("Fragmente",            "frag_scan"),
    ("Avec Leurres",         "decoy_scan"),
    ("Port Source 53",       "source_port"),
    ("IPv6",                 "ipv6_scan"),
    ("Timing T1 Sneaky",     "timing_t1"),
    ("Timing T2 Lent",       "timing_t2"),
    ("Reseau Instable",      "slow_scan"),
    ("Timing T3 Normal",     "timing_t3"),
    ("Timing T4 Aggressif",  "timing_t4"),
    ("Timing T5 Insane",     "timing_t5"),
    ("Debit Min 1000",       "min_rate"),
    ("Debit Max 300",        "max_rate"),
    ("OS+Version Intensite", "os_version_full"),
    ("Scan Complet Avance",  "full_advanced"),
]

SCRIPT_SCANS = [
    ("Auth",       "script_auth"),
    ("Brute",      "script_brute"),
    ("Discovery",  "script_discovery"),
    ("Safe",       "script_safe"),
    ("Malware",    "script_malware"),
    ("HTTP",       "script_http"),
    ("SMB",        "script_smb"),
    ("SSH",        "script_ssh"),
    ("FTP",        "script_ftp"),
    ("DNS",        "script_dns"),
    ("NFS",        "script_nfs"),
    ("SNMP",       "script_snmp"),
    ("SMTP",       "script_smtp"),
]

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Nmap Scanner")
        self.configure(bg="#1e1e1e")
        self.resizable(True, True)
        self.geometry("1000x750")
        self.running = False
        self.advanced_visible = False
        self.scripts_visible = False
        self._build()

    def _build(self):
        top = tk.Frame(self, bg="#1e1e1e", pady=8, padx=10)
        top.pack(fill="x")

        tk.Label(top, text="Cible IP :", bg="#1e1e1e", fg="#cccccc",
                 font=("Courier", 11)).pack(side="left")
        self.ip_var = tk.StringVar(value="192.168.1.")
        ip_entry = tk.Entry(top, textvariable=self.ip_var, font=("Courier", 12),
                            bg="#2d2d2d", fg="#ffffff", insertbackground="white",
                            relief="flat", width=20, bd=4)
        ip_entry.pack(side="left", padx=8)

        tk.Label(top, text="Port specifique :", bg="#1e1e1e", fg="#cccccc",
                 font=("Courier", 11)).pack(side="left", padx=(20, 4))
        self.port_var = tk.StringVar(value="23")
        tk.Entry(top, textvariable=self.port_var, font=("Courier", 12),
                 bg="#2d2d2d", fg="#ffffff", insertbackground="white",
                 relief="flat", width=6, bd=4).pack(side="left")

        self._btn(top, "Scan Port Specifique", lambda: self._run("port_specific", self.port_var.get()),
                  "#444466", side="left", padx=(10, 0))
        self._btn(top, "Telnet Port 23", lambda: self._run("telnet_scan"),
                  "green", side="left", padx=(6, 0))
        self._btn(top, "Stoper le scan", lambda: sys.exit(0),
                  "#663333", side="left", padx=(6, 0))

        self.status_lbl = tk.Label(top, text="Pret", bg="#1e1e1e", fg="#888888",
                                   font=("Courier", 10))
        self.status_lbl.pack(side="right", padx=10)

        sep = tk.Frame(self, bg="#333333", height=1)
        sep.pack(fill="x")

        scroll_outer = tk.Frame(self, bg="#1e1e1e")
        scroll_outer.pack(fill="both", expand=True)

        canvas = tk.Canvas(scroll_outer, bg="#1e1e1e", highlightthickness=0)
        scrollbar = ttk.Scrollbar(scroll_outer, orient="vertical", command=canvas.yview)
        self.panel = tk.Frame(canvas, bg="#1e1e1e")
        self.panel.bind("<Configure>",
                        lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=self.panel, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        canvas.bind_all("<MouseWheel>", lambda e: canvas.yview_scroll(-1*(e.delta//120), "units"))

        self._section("SCANS DE BASE", BASIC_SCANS, "#1e1e1e")

        adv_toggle = tk.Frame(self.panel, bg="#1e1e1e")
        adv_toggle.pack(fill="x", padx=10, pady=(8, 0))
        self.adv_btn = tk.Button(adv_toggle, text="[ SCANS AVANCES  afficher ]",
                                 bg="#2a2a2a", fg="#aaaaaa", font=("Courier", 10),
                                 relief="flat", bd=0, cursor="hand2",
                                 command=self._toggle_advanced)
        self.adv_btn.pack(anchor="w")
        self.adv_frame = tk.Frame(self.panel, bg="#1e1e1e")

        self._make_grid(self.adv_frame, ADVANCED_SCANS)

        scr_toggle = tk.Frame(self.panel, bg="#1e1e1e")
        scr_toggle.pack(fill="x", padx=10, pady=(8, 0))
        self.scr_btn = tk.Button(scr_toggle, text="[ SCRIPTS NSE  afficher ]",
                                 bg="#2a2a2a", fg="#aaaaaa", font=("Courier", 10),
                                 relief="flat", bd=0, cursor="hand2",
                                 command=self._toggle_scripts)
        self.scr_btn.pack(anchor="w")
        self.scr_frame = tk.Frame(self.panel, bg="#1e1e1e")
        self._make_grid(self.scr_frame, SCRIPT_SCANS)

        tk.Frame(self, bg="#333333", height=1).pack(fill="x")

        out_frame = tk.Frame(self, bg="#1e1e1e")
        out_frame.pack(fill="both", expand=True, padx=10, pady=8)

        bar = tk.Frame(out_frame, bg="#1e1e1e")
        bar.pack(fill="x", pady=(0, 4))
        tk.Label(bar, text="RESULTATS", bg="#1e1e1e", fg="#888888",
                 font=("Courier", 9)).pack(side="left")
        tk.Button(bar, text="Effacer", bg="#2a2a2a", fg="#888888",
                  font=("Courier", 9), relief="flat", bd=0, cursor="hand2",
                  command=self._clear).pack(side="right")

        self.output = scrolledtext.ScrolledText(
            out_frame, bg="#0d0d0d", fg="#00ff88", font=("Courier", 10),
            relief="flat", bd=0, wrap="word", state="disabled")
        self.output.pack(fill="both", expand=True)
        self.output.tag_config("alert", foreground="#ff4444")
        self.output.tag_config("info",  foreground="#4488ff")

    def _section(self, title, items, bg):
        hdr = tk.Frame(self.panel, bg=bg)
        hdr.pack(fill="x", padx=10, pady=(10, 4))
        tk.Label(hdr, text=title, bg=bg, fg="#888888",
                 font=("Courier", 9)).pack(anchor="w")
        self._make_grid(self.panel, items)

    def _make_grid(self, parent, items):
        frame = tk.Frame(parent, bg="#1e1e1e")
        frame.pack(fill="x", padx=10, pady=2)
        col = 0
        row = 0
        for label, cmd in items:
            c = cmd
            b = tk.Button(frame, text=label, bg="#252525", fg="#dddddd",
                          font=("Courier", 10), relief="flat", bd=0,
                          padx=10, pady=6, cursor="hand2",
                          activebackground="#3a3a3a", activeforeground="#ffffff",
                          command=lambda c=c: self._run(c))
            b.grid(row=row, column=col, padx=4, pady=3, sticky="ew")
            frame.columnconfigure(col, weight=1)
            col += 1
            if col >= 5:
                col = 0
                row += 1

    def _btn(self, parent, text, cmd, bg, side="left", padx=4):
        tk.Button(parent, text=text, bg=bg, fg="#ffffff",
                  font=("Courier", 10), relief="flat", bd=0,
                  padx=10, pady=5, cursor="hand2",
                  command=cmd).pack(side=side, padx=padx)

    def _toggle_advanced(self):
        if self.advanced_visible:
            self.adv_frame.pack_forget()
            self.adv_btn.config(text="[ SCANS AVANCES  afficher ]")
        else:
            self.adv_frame.pack(fill="x", padx=10, pady=2)
            self.adv_btn.config(text="[ SCANS AVANCES  masquer ]")
        self.advanced_visible = not self.advanced_visible

    def _toggle_scripts(self):
        if self.scripts_visible:
            self.scr_frame.pack_forget()
            self.scr_btn.config(text="[ SCRIPTS NSE  afficher ]")
        else:
            self.scr_frame.pack(fill="x", padx=10, pady=2)
            self.scr_btn.config(text="[ SCRIPTS NSE  masquer ]")
        self.scripts_visible = not self.scripts_visible

    def _clear(self):
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        self.output.configure(state="disabled")

    def _write(self, text, tag=None):
        self.output.configure(state="normal")
        if tag:
            self.output.insert("end", text, tag)
        else:
            self.output.insert("end", text)
        self.output.see("end")
        self.output.configure(state="disabled")

    def _set_status(self, text, color="#888888"):
        self.status_lbl.config(text=text, fg=color)

    def _run(self, cmd, extra=None):
        if self.running:
            return
        ip = self.ip_var.get().strip()
        if not ip:
            self._write("Entrez une IP valide.\n", "alert")
            return
        self.running = True
        self._set_status("En cours...", "#ffaa00")
        self._clear()
        t = threading.Thread(target=self._execute, args=(ip, cmd, extra), daemon=True)
        t.start()

    def _execute(self, ip, cmd, extra):
        args = ["sudo","-n","bash", SCRIPT, ip, cmd]
        if extra:
            args.append(extra)
        try:
            proc = subprocess.Popen(args, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True)
            for line in proc.stdout:
                tag = None
                if "CRITIQUE" in line or "OUVERT" in line or "alert" in line.lower():
                    tag = "alert"
                elif "DEBUT:" in line or "FIN:" in line or "RAPPORT" in line:
                    tag = "info"
                self.after(0, self._write, line, tag)
            proc.wait()
            status = "Termine" if proc.returncode == 0 else "Erreur"
            color  = "#00ff88" if proc.returncode == 0 else "#ff4444"
            self.after(0, self._set_status, status, color)
        except Exception as e:
            self.after(0, self._write, f"Erreur: {e}\n", "alert")
            self.after(0, self._set_status, "Erreur", "#ff4444")
        finally:
            self.running = False

if __name__ == "__main__":
    App().mainloop()
