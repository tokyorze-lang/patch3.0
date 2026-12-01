import json
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from pathlib import Path
from datetime import datetime
from .scanner import scan_path, scan_system, YARA_AVAILABLE
from .quarantine import quarantine_file, list_quarantined, restore_file
from .processes import list_processes
from .monitor import start_monitor

BG = "#09090d"
PANEL = "#15151d"
PANEL2 = "#1c1c26"
PINK = "#f02bc8"
PINK2 = "#ff78e6"
TEXT = "#f4eff7"
MUTED = "#a7a0b0"
GREEN = "#6fe3b1"
RED = "#ff5b88"
LINE = "#30303c"

class PinkCyberApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Pink Cyber | Security Center")
        self.root.geometry("1260x790")
        self.root.minsize(980, 650)
        self.root.configure(bg=BG)
        self.last_results = []
        self.scan_cancel = threading.Event()
        self.finding_paths = {}
        self.observer = None
        self._style()
        self._build()
        self.show_dashboard()

    def _style(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview", background=PANEL2, foreground=TEXT,
                        fieldbackground=PANEL2, rowheight=27, borderwidth=0)
        style.configure("Treeview.Heading", background="#242431", foreground=PINK2,
                        relief="flat", font=("Segoe UI", 9, "bold"))
        style.map("Treeview", background=[("selected", "#51204b")])
        style.configure("Horizontal.TProgressbar", troughcolor="#292431",
                        background=PINK, bordercolor="#292431", lightcolor=PINK,
                        darkcolor=PINK)

    def _build(self):
        top = tk.Frame(self.root, bg="#111117", height=58)
        top.pack(fill="x")
        top.pack_propagate(False)
        tk.Label(top, text="✦", fg=PINK, bg="#111117",
                 font=("Segoe UI", 25, "bold")).pack(side="left", padx=(22, 7))
        tk.Label(top, text="PINK CYBER", fg=TEXT, bg="#111117",
                 font=("Segoe UI", 15, "bold")).pack(side="left")
        tk.Label(top, text="INDEPENDENT SECURITY ENGINE  /  v3.0",
                 fg=MUTED, bg="#111117", font=("Segoe UI", 8)).pack(side="left", padx=16)
        tk.Label(top, text="● SYSTEM READY", fg=GREEN, bg="#111117",
                 font=("Segoe UI", 9, "bold")).pack(side="right", padx=24)

        body = tk.Frame(self.root, bg=BG)
        body.pack(fill="both", expand=True)
        side = tk.Frame(body, bg="#111117", width=72)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        for label, command in [
            ("▦", self.show_dashboard), ("◈", self.choose_scan),
            ("⌁", self.show_processes), ("◎", self.show_monitor),
            ("ⓘ", self.show_about), ("♧", self.show_quarantine)
        ]:
            b = tk.Button(side, text=label, command=command, bg="#111117",
                          fg=PINK2, activebackground="#30202f", activeforeground="white",
                          bd=0, font=("Segoe UI Symbol", 19), cursor="hand2")
            b.pack(fill="x", pady=9, ipady=7)
        tk.Label(side, text="PC", fg=PINK, bg="#111117",
                 font=("Segoe UI", 10, "bold")).pack(side="bottom", pady=20)

        self.content = tk.Frame(body, bg=BG)
        self.content.pack(side="left", fill="both", expand=True, padx=22, pady=20)
        self.status = tk.StringVar(value="Aguardando ação")
        footer = tk.Label(self.root, textvariable=self.status, anchor="w",
                          bg="#111117", fg=MUTED, padx=18, pady=7,
                          font=("Segoe UI", 8))
        footer.pack(fill="x", side="bottom")

    def clear(self):
        for child in self.content.winfo_children():
            child.destroy()

    def heading(self, title, subtitle):
        tk.Label(self.content, text=title, fg=TEXT, bg=BG,
                 font=("Segoe UI", 21, "bold")).pack(anchor="w")
        tk.Label(self.content, text=subtitle, fg=MUTED, bg=BG,
                 font=("Segoe UI", 9)).pack(anchor="w", pady=(3, 17))

    def panel(self, parent, title, subtitle=None):
        frame = tk.Frame(parent, bg=PANEL, highlightbackground=LINE, highlightthickness=1)
        tk.Label(frame, text=title, fg=TEXT, bg=PANEL,
                 font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=16, pady=(14, 2))
        if subtitle:
            tk.Label(frame, text=subtitle, fg=MUTED, bg=PANEL,
                     font=("Segoe UI", 8)).pack(anchor="w", padx=16, pady=(0, 10))
        return frame

    def action_button(self, parent, text, command, primary=True):
        return tk.Button(parent, text=text, command=command,
                         bg=PINK if primary else PANEL2, fg="#100b12" if primary else TEXT,
                         activebackground=PINK2, activeforeground="#100b12",
                         bd=0, padx=16, pady=10, font=("Segoe UI", 9, "bold"),
                         cursor="hand2")

    def show_dashboard(self):
        self.clear()
        self.heading("Security overview", "CENTRAL DE SEGURANÇA  /  VISÃO GERAL DO SISTEMA")
        row = tk.Frame(self.content, bg=BG)
        row.pack(fill="x")
        stats = [("ENGINE", "ACTIVE", GREEN), ("FILES SCANNED", str(len(self.last_results)), PINK2),
                 ("ALERTS", str(sum(bool(x.get("alerts")) for x in self.last_results)), RED)]
        for title, value, color in stats:
            card = self.panel(row, title, "PINK CYBER ENGINE")
            card.pack(side="left", fill="both", expand=True, padx=(0, 12), pady=(0, 14))
            tk.Label(card, text=value, fg=color, bg=PANEL,
                     font=("Segoe UI", 22, "bold")).pack(anchor="w", padx=16, pady=(4, 15))

        grid = tk.Frame(self.content, bg=BG)
        grid.pack(fill="both", expand=True)
        left = self.panel(grid, "Immediate actions", "Execute uma análise ou consulte a atividade do sistema")
        left.pack(side="left", fill="both", expand=True, padx=(0, 12))
        self.action_button(left, "✦  FULL PC SCAN", self.start_full_scan).pack(anchor="w", padx=16, pady=(18, 8))
        self.action_button(left, "SCAN FILES / FOLDER", self.choose_scan, False).pack(anchor="w", padx=16, pady=8)
        self.action_button(left, "QUARANTINE CENTER", self.show_quarantine, False).pack(anchor="w", padx=16, pady=8)
        self.action_button(left, "PROCESS INVENTORY", self.show_processes, False).pack(anchor="w", padx=16, pady=8)
        self.action_button(left, "LIVE FOLDER MONITOR", self.show_monitor, False).pack(anchor="w", padx=16, pady=8)
        tk.Label(left, text="Detection modules", fg=PINK2, bg=PANEL,
                 font=("Segoe UI", 10, "bold")).pack(anchor="w", padx=16, pady=(24, 8))
        for line in ["SHA-256 file fingerprinting", "YARA rules: " + ("available" if YARA_AVAILABLE else "not installed"),
                     "Conservative file heuristics", "Process inventory (read-only)", "JSON scan reports", "Full scan: local fixed/removable drives"]:
            tk.Label(left, text="•  " + line, fg=MUTED, bg=PANEL,
                     font=("Segoe UI", 9)).pack(anchor="w", padx=18, pady=4)

        right = self.panel(grid, "Recent findings", "Resultados da última análise")
        right.pack(side="left", fill="both", expand=True)
        if not self.last_results:
            tk.Label(right, text="No scan data yet", fg=MUTED, bg=PANEL,
                     font=("Segoe UI", 12)).pack(anchor="center", expand=True, pady=55)
        else:
            for item in self.last_results[:7]:
                alerts = item.get("alerts", [])
                color = RED if alerts else GREEN
                text = Path(item["path"]).name + ("  •  ALERT" if alerts else "  •  no indicators")
                tk.Label(right, text=text, fg=color, bg=PANEL,
                         font=("Segoe UI", 9)).pack(anchor="w", padx=16, pady=7)


    def start_full_scan(self):
        if not messagebox.askyesno(
            "Pink Cyber - Full PC Scan",
            "O Pink Cyber vai analisar arquivos em todas as unidades locais fixas e removíveis acessíveis. "
            "A análise pode levar bastante tempo. Nenhum arquivo será alterado durante a varredura.\n\n"
            "Deseja continuar?"
        ):
            return
        self.scan_cancel.clear()
        self.clear()
        self.heading("Full PC scan", "ANÁLISE DE UNIDADES LOCAIS • SOMENTE LEITURA")
        panel = self.panel(self.content, "System-wide analysis",
                           "Lendo arquivos. Pastas protegidas podem ser ignoradas pelo Windows por falta de permissão.")
        panel.pack(fill="x", pady=8)
        progress = ttk.Progressbar(panel, mode="indeterminate")
        progress.pack(fill="x", padx=18, pady=18)
        progress.start(12)
        detail = tk.StringVar(value="Preparando unidades locais...")
        tk.Label(panel, textvariable=detail, fg=MUTED, bg=PANEL).pack(anchor="w", padx=18, pady=(0, 12))
        self.action_button(panel, "CANCEL SCAN", self.scan_cancel.set, False).pack(anchor="w", padx=18, pady=(0, 16))
        self.status.set("Full PC scan em andamento...")
        def on_progress(count, current):
            self.root.after(0, lambda: detail.set(f"{count:,} arquivos analisados • {current}"))
        def worker():
            try:
                result = scan_system(on_progress, self.scan_cancel)
                report = Path.home() / "PinkCyber_Full_System_Report.json"
                report.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
                self.last_results = result["results"]
                self.root.after(0, lambda: (
                    progress.stop(),
                    self.show_full_scan_results(result, report)
                ))
            except Exception as exc:
                self.root.after(0, lambda: (progress.stop(), messagebox.showerror("Pink Cyber", str(exc)), self.show_dashboard()))
        threading.Thread(target=worker, daemon=True).start()

    def show_full_scan_results(self, result, report):
        self.clear()
        summary = result["summary"]
        self.heading("Full PC scan results",
                     f"{summary['files_scanned']:,} ARQUIVOS ANALISADOS • {summary['alerts']} ITENS COM INDICADORES")
        panel = self.panel(self.content, "Detection findings",
                           "Selecione itens para isolar. O Pink Cyber não apaga arquivos.")
        panel.pack(fill="both", expand=True)
        tree = ttk.Treeview(panel, columns=("level", "name", "path", "reason"), show="headings")
        for col, label, width in [
            ("level", "CLASSIFICATION", 130), ("name", "FILE", 190),
            ("path", "LOCATION", 470), ("reason", "DETECTION EVIDENCE", 360)
        ]:
            tree.heading(col, text=label)
            tree.column(col, width=width, anchor="w")
        tree.pack(fill="both", expand=True, padx=12, pady=12)
        self.finding_paths = {}
        for item in result["results"]:
            alerts = item.get("alerts", [])
            if not alerts:
                continue
            severities = {a.get("severity") for a in alerts}
            level = "MALICIOUS?" if "high" in severities else ("SUSPICIOUS" if "medium" in severities else "REVIEW")
            reason = "; ".join(a.get("message", "") for a in alerts[:2])
            iid = tree.insert("", "end", values=(level, Path(item["path"]).name, item["path"], reason))
            self.finding_paths[iid] = item["path"]
        controls = tk.Frame(panel, bg=PANEL)
        controls.pack(fill="x", padx=12, pady=(0, 12))
        self.action_button(controls, "ISOLATE SELECTED FILES", lambda: self.isolate_selected(tree)).pack(side="left", padx=(0, 8))
        self.action_button(controls, "OPEN QUARANTINE", self.show_quarantine, False).pack(side="left")
        if not self.finding_paths:
            tk.Label(panel, text="Nenhum indicador encontrado nesta análise. Isso não garante que o PC esteja livre de malware.",
                     fg=MUTED, bg=PANEL).pack(anchor="w", padx=16, pady=8)
        self.status.set(f"Concluído • {summary['files_scanned']:,} arquivos • {summary['alerts']} indicadores • relatório: {report}")

    def isolate_selected(self, tree):
        selected = tree.selection()
        if not selected:
            messagebox.showinfo("Pink Cyber", "Selecione um ou mais arquivos na lista.")
            return
        paths = [self.finding_paths[iid] for iid in selected if iid in self.finding_paths]
        if not messagebox.askyesno(
            "Confirmar quarentena",
            f"Isolar {len(paths)} arquivo(s) selecionado(s)?\n\n"
            "Os arquivos serão movidos para a quarentena local, não apagados. "
            "Arquivos em diretórios críticos do Windows/Program Files serão bloqueados."
        ):
            return
        moved, errors = 0, []
        for path in paths:
            try:
                quarantine_file(path)
                moved += 1
            except Exception as exc:
                errors.append(f"{Path(path).name}: {exc}")
        message = f"{moved} arquivo(s) isolado(s)."
        if errors:
            message += "\n\nNão foi possível isolar:\n" + "\n".join(errors[:8])
        messagebox.showinfo("Pink Cyber - Quarentena", message)
        self.show_quarantine()

    def show_quarantine(self):
        self.clear()
        self.heading("Quarantine center", "ARQUIVOS ISOLADOS • RESTAURAÇÃO DISPONÍVEL")
        panel = self.panel(self.content, "Isolated files",
                           "Os arquivos permanecem no computador, fora do local original, com SHA-256 registrado.")
        panel.pack(fill="both", expand=True)
        tree = ttk.Treeview(panel, columns=("name", "original", "hash", "date"), show="headings")
        for col, label, width in [
            ("name", "QUARANTINED FILE", 180), ("original", "ORIGINAL LOCATION", 470),
            ("hash", "SHA-256", 300), ("date", "DATE", 180)
        ]:
            tree.heading(col, text=label)
            tree.column(col, width=width, anchor="w")
        tree.pack(fill="both", expand=True, padx=12, pady=12)
        entries = list_quarantined()
        ids = {}
        for item in entries:
            iid = tree.insert("", "end", values=(
                Path(item["original_path"]).name, item["original_path"],
                item["sha256"], item["quarantined_at"][:19].replace("T", " ")
            ))
            ids[iid] = item["id"]
        def restore_selected():
            selection = tree.selection()
            if not selection:
                messagebox.showinfo("Pink Cyber", "Selecione um arquivo para restaurar.")
                return
            if not messagebox.askyesno("Restaurar arquivo", "Restaurar o arquivo ao caminho original? Só faça isso se tiver certeza de que é seguro."):
                return
            ok, errors = 0, []
            for iid in selection:
                try:
                    restore_file(ids[iid])
                    ok += 1
                except Exception as exc:
                    errors.append(str(exc))
            msg = f"{ok} arquivo(s) restaurado(s)."
            if errors:
                msg += "\n" + "\n".join(errors[:5])
            messagebox.showinfo("Pink Cyber", msg)
            self.show_quarantine()
        self.action_button(panel, "RESTORE SELECTED", restore_selected).pack(anchor="w", padx=12, pady=(0, 12))
        self.status.set(f"{len(entries)} arquivo(s) na quarentena")

    def choose_scan(self):
        path = filedialog.askdirectory(title="Selecione uma pasta para analisar")
        if not path:
            path = filedialog.askopenfilename(title="Ou selecione um arquivo")
        if path:
            self.run_scan(path)

    def run_scan(self, path):
        self.clear()
        self.heading("Scanning in progress", path)
        box = self.panel(self.content, "Analysis engine", "Lendo arquivos e calculando SHA-256. Nenhum arquivo será alterado.")
        box.pack(fill="x", pady=8)
        progress = ttk.Progressbar(box, mode="determinate", maximum=100)
        progress.pack(fill="x", padx=18, pady=18)
        detail = tk.StringVar(value="Preparando análise...")
        tk.Label(box, textvariable=detail, fg=MUTED, bg=PANEL).pack(anchor="w", padx=18, pady=(0, 16))
        self.status.set("Análise em andamento...")
        def on_progress(index, total, current):
            self.root.after(0, lambda: (
                progress.configure(value=(index / max(total, 1)) * 100),
                detail.set(f"{index}/{total}  •  {current.name}")
            ))
        def worker():
            try:
                result = scan_path(Path(path), on_progress)
                report = Path.home() / "PinkCyber_Report.json"
                report.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
                self.last_results = result["results"]
                self.root.after(0, lambda: self.scan_done(result, report))
            except Exception as exc:
                self.root.after(0, lambda: messagebox.showerror("Pink Cyber", str(exc)))
                self.root.after(0, self.show_dashboard)
        threading.Thread(target=worker, daemon=True).start()

    def scan_done(self, result, report):
        s = result["summary"]
        self.status.set(f"Concluído • {s['files_scanned']} arquivos • {s['alerts']} alertas")
        messagebox.showinfo("Pink Cyber - Scan concluído",
            f"Arquivos analisados: {s['files_scanned']}\\nAlertas: {s['alerts']}\\nRelatório: {report}")
        self.show_dashboard()

    def show_processes(self):
        self.clear()
        self.heading("Process inventory", "LISTA INFORMATIVA • O PINK CYBER NÃO ENCERRA PROCESSOS")
        panel = self.panel(self.content, "Running processes", "Processos visíveis para a conta atual")
        panel.pack(fill="both", expand=True)
        tree = ttk.Treeview(panel, columns=("pid", "name", "path"), show="headings")
        for col, label, width in [("pid", "PID", 90), ("name", "PROCESS", 230), ("path", "EXECUTABLE PATH", 650)]:
            tree.heading(col, text=label)
            tree.column(col, width=width)
        tree.pack(fill="both", expand=True, padx=12, pady=12)
        def worker():
            data = list_processes()
            def fill():
                for p in data:
                    tree.insert("", "end", values=(p["pid"], p["name"], p["executable"] or "Access unavailable"))
                self.status.set(f"{len(data)} processos listados")
            self.root.after(0, fill)
        threading.Thread(target=worker, daemon=True).start()

    def show_monitor(self):
        self.clear()
        self.heading("Live folder monitor", "OBSERVA CRIAÇÃO E MODIFICAÇÃO DE ARQUIVOS EM UMA PASTA")
        panel = self.panel(self.content, "Monitoring console", "O monitoramento não bloqueia nem modifica arquivos")
        panel.pack(fill="both", expand=True)
        log = tk.Text(panel, bg="#0d0d13", fg=PINK2, insertbackground=TEXT,
                      relief="flat", height=18, font=("Consolas", 9))
        log.pack(fill="both", expand=True, padx=14, pady=14)
        def start():
            folder = filedialog.askdirectory(title="Escolha a pasta para monitorar")
            if not folder:
                return
            try:
                if self.observer:
                    self.observer.stop()
                    self.observer.join(timeout=2)
                def event_callback(kind, result):
                    def add():
                        log.insert("end", f"[{kind}] {result['path']}\\n")
                        for a in result["alerts"]:
                            log.insert("end", f"   ALERTA {a['severity'].upper()}: {a['message']}\\n")
                        log.see("end")
                    self.root.after(0, add)
                self.observer = start_monitor(folder, event_callback)
                log.insert("end", f"Monitorando: {folder}\\n")
                self.status.set("Monitoramento ativo")
            except Exception as exc:
                messagebox.showerror("Pink Cyber", str(exc))
        self.action_button(panel, "START / CHANGE FOLDER", start).pack(anchor="w", padx=14, pady=(0, 14))

    def show_about(self):
        self.clear()
        self.heading("About Pink Cyber", "INDEPENDENT EXPERIMENTAL FILE ANALYSIS ENGINE")
        panel = self.panel(self.content, "Pink Cyber 1.1.0",
            "Projeto experimental com interface desktop inspirada na referência visual enviada.")
        panel.pack(fill="x")
        for line in [
            "• SHA-256: calcula a impressão digital dos arquivos.",
            "• YARA: executa regras locais quando o módulo está disponível.",
            "• Heurísticas: sinaliza alguns padrões simples, sem afirmar que são malware.",
            "• Processos: apenas inventário; nenhum processo é encerrado.",
            "• Monitor: observa eventos em pastas escolhidas.",
            "• Relatórios: salva PinkCyber_Report.json na pasta do usuário."
        ]:
            tk.Label(panel, text=line, fg=MUTED, bg=PANEL,
                     font=("Segoe UI", 10)).pack(anchor="w", padx=18, pady=7)
        tk.Label(panel, text="IMPORTANTE: não é um antivírus comercial nem proteção em tempo real de sistema.",
                 fg=RED, bg=PANEL, font=("Segoe UI", 9, "bold")).pack(anchor="w", padx=18, pady=16)

    def close(self):
        if self.observer:
            self.observer.stop()
            self.observer.join(timeout=2)
        self.root.destroy()

def main():
    root = tk.Tk()
    app = PinkCyberApp(root)
    root.protocol("WM_DELETE_WINDOW", app.close)
    root.mainloop()
