
import json
import threading
import random
import tkinter as tk

from tkinter import ttk, filedialog, messagebox
from pathlib import Path

from .scanner import scan_path, scan_system, YARA_AVAILABLE
from .ai_engine import assess_existing_result
from .quarantine import (
    quarantine_file,
    list_quarantined,
    restore_file
)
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
        self.root.title("Pink Cyber 4.0 | Hello Kitty Security")
        self.root.geometry("1260x790")
        self.root.minsize(980, 650)
        self.root.configure(bg=BG)

        self.last_results = []
        self.scan_cancel = threading.Event()
        self.finding_paths = {}
        self.observer = None
        self._rain_job = None
        self._rain_columns = []

        self._style()
        self._build()
        self.show_dashboard()

    def _style(self):
        style = ttk.Style()
        style.theme_use("clam")

        style.configure(
            "Treeview",
            background=PANEL2,
            foreground=TEXT,
            fieldbackground=PANEL2,
            rowheight=27,
            borderwidth=0
        )

        style.configure(
            "Treeview.Heading",
            background="#242431",
            foreground=PINK2,
            relief="flat",
            font=("Segoe UI", 9, "bold")
        )

        style.map(
            "Treeview",
            background=[("selected", "#51204b")]
        )

        style.configure(
            "Horizontal.TProgressbar",
            troughcolor="#292431",
            background=PINK,
            bordercolor="#292431",
            lightcolor=PINK,
            darkcolor=PINK
        )

    def _build(self):
        top = tk.Frame(self.root, bg="#111117", height=58)
        top.pack(fill="x")
        top.pack_propagate(False)

        self.rain = tk.Canvas(
            top,
            bg="#111117",
            height=58,
            highlightthickness=0
        )
        self.rain.place(relwidth=1, relheight=1)

        self._init_code_rain()

        tk.Label(
            top, text="♡", fg=PINK, bg="#111117",
            font=("Segoe UI", 25, "bold")
        ).pack(side="left", padx=(22, 7))

        tk.Label(
            top, text="PINK CYBER", fg=TEXT, bg="#111117",
            font=("Segoe UI", 15, "bold")
        ).pack(side="left")

        tk.Label(
            top,
            text="HELLO KITTY CYBER SHIELD  /  v4.0",
            fg=MUTED,
            bg="#111117",
            font=("Segoe UI", 8)
        ).pack(side="left", padx=16)

        tk.Label(
            top,
            text="● SYSTEM READY",
            fg=GREEN,
            bg="#111117",
            font=("Segoe UI", 9, "bold")
        ).pack(side="right", padx=24)

        body = tk.Frame(self.root, bg=BG)
        body.pack(fill="both", expand=True)

        side = tk.Frame(body, bg="#111117", width=72)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)

        for label, command in [
            ("🎀", self.show_dashboard),
            ("♡", self.choose_scan),
            ("⌁", self.show_processes),
            ("◎", self.show_monitor),
            ("ⓘ", self.show_about),
            ("♧", self.show_quarantine)
        ]:
            button = tk.Button(
                side,
                text=label,
                command=command,
                bg="#111117",
                fg=PINK2,
                activebackground="#30202f",
                activeforeground="white",
                bd=0,
                font=("Segoe UI Symbol", 19),
                cursor="hand2"
            )
            button.pack(fill="x", pady=9, ipady=7)

        tk.Label(
            side, text="PC", fg=PINK, bg="#111117",
            font=("Segoe UI", 10, "bold")
        ).pack(side="bottom", pady=20)

        self.content = tk.Frame(body, bg=BG)
        self.content.pack(
            side="left",
            fill="both",
            expand=True,
            padx=22,
            pady=20
        )

        self.status = tk.StringVar(value="Aguardando ação")

        footer = tk.Label(
            self.root,
            textvariable=self.status,
            anchor="w",
            bg="#111117",
            fg=MUTED,
            padx=18,
            pady=7,
            font=("Segoe UI", 8)
        )
        footer.pack(fill="x", side="bottom")

    def _init_code_rain(self):
        width = max(self.rain.winfo_width(), 900)

        self._rain_columns = [
            {
                "x": x,
                "y": random.randint(-58, 58),
                "speed": random.randint(3, 8)
            }
            for x in range(8, width, 24)
        ]

        self._draw_code_rain()

    def _draw_code_rain(self):
        if not self.root.winfo_exists():
            return

        width = max(self.rain.winfo_width(), 900)

        if len(self._rain_columns) < width // 24:
            self._rain_columns = [
                {
                    "x": x,
                    "y": random.randint(-58, 58),
                    "speed": random.randint(3, 8)
                }
                for x in range(8, width, 24)
            ]

        self.rain.delete("all")
        glyphs = "01{}[]<>/\\*+"

        for drop in self._rain_columns:
            y = drop["y"]

            self.rain.create_text(
                drop["x"], y,
                text=random.choice(glyphs),
                fill="#d83ab9",
                font=("Consolas", 9),
                anchor="nw"
            )

            self.rain.create_text(
                drop["x"], y - 14,
                text=random.choice(glyphs),
                fill="#762064",
                font=("Consolas", 8),
                anchor="nw"
            )

            drop["y"] += drop["speed"]

            if drop["y"] > 62:
                drop["y"] = random.randint(-65, -15)

        self._rain_job = self.root.after(
            120,
            self._draw_code_rain
        )

    def clear(self):
        for child in self.content.winfo_children():
            child.destroy()

    def heading(self, title, subtitle):
        tk.Label(
            self.content,
            text=title,
            fg=TEXT,
            bg=BG,
            font=("Segoe UI", 21, "bold")
        ).pack(anchor="w")

        tk.Label(
            self.content,
            text=subtitle,
            fg=MUTED,
            bg=BG,
            font=("Segoe UI", 9)
        ).pack(anchor="w", pady=(3, 17))

    def panel(self, parent, title, subtitle=None):
        frame = tk.Frame(
            parent,
            bg=PANEL,
            highlightbackground=LINE,
            highlightthickness=1
        )

        tk.Label(
            frame,
            text=title,
            fg=TEXT,
            bg=PANEL,
            font=("Segoe UI", 11, "bold")
        ).pack(anchor="w", padx=16, pady=(14, 2))

        if subtitle:
            tk.Label(
                frame,
                text=subtitle,
                fg=MUTED,
                bg=PANEL,
                font=("Segoe UI", 8)
            ).pack(anchor="w", padx=16, pady=(0, 10))

        return frame

    def action_button(self, parent, text, command, primary=True):
        return tk.Button(
            parent,
            text=text,
            command=command,
            bg=PINK if primary else PANEL2,
            fg="#100b12" if primary else TEXT,
            activebackground=PINK2,
            activeforeground="#100b12",
            bd=0,
            padx=16,
            pady=10,
            font=("Segoe UI", 9, "bold"),
            cursor="hand2"
        )

    def show_dashboard(self):
        self.clear()
        self.heading(
            "Security overview",
            "CENTRAL DE SEGURANÇA / VISÃO GERAL DO SISTEMA"
        )

        row = tk.Frame(self.content, bg=BG)
        row.pack(fill="x")

        stats = [
            ("ENGINE", "ACTIVE", GREEN),
            ("FILES SCANNED", str(len(self.last_results)), PINK2),
            (
                "ALERTS",
                str(sum(bool(x.get("alerts")) for x in self.last_results)),
                RED
            )
        ]

        for title, value, color in stats:
            card = self.panel(row, title, "PINK CYBER ENGINE")
            card.pack(
                side="left",
                fill="both",
                expand=True,
                padx=(0, 12),
                pady=(0, 14)
            )

            tk.Label(
                card,
                text=value,
                fg=color,
                bg=PANEL,
                font=("Segoe UI", 22, "bold")
            ).pack(anchor="w", padx=16, pady=(4, 15))

        grid = tk.Frame(self.content, bg=BG)
        grid.pack(fill="both", expand=True)

        left = self.panel(
            grid,
            "Immediate actions",
            "Execute uma análise ou consulte a atividade do sistema"
        )
        left.pack(side="left", fill="both", expand=True, padx=(0, 12))

        actions = [
            ("♡ KITTY FULL SYSTEM SCAN", self.start_full_scan, True),
            ("KITTY SCAN FILES / FOLDER", self.choose_scan, False),
            ("KITTY QUARANTINE CENTER", self.show_quarantine, False),
            ("KITTY PROCESS INVENTORY", self.show_processes, False),
            ("KITTY LIVE MONITOR", self.show_monitor, False)
        ]

        for label, command, primary in actions:
            self.action_button(
                left, label, command, primary
            ).pack(anchor="w", padx=16, pady=8)

        tk.Label(
            left,
            text="Detection modules",
            fg=PINK2,
            bg=PANEL,
            font=("Segoe UI", 10, "bold")
        ).pack(anchor="w", padx=16, pady=(20, 8))

        modules = [
            "SHA-256 file fingerprinting",
            "YARA rules: " + ("available" if YARA_AVAILABLE else "not installed"),
            "Explainable AI-assisted triage",
            "Conservative file heuristics",
            "Process inventory (read-only)",
            "JSON scan reports",
            "Full scan: local fixed/removable drives"
        ]

        for line in modules:
            tk.Label(
                left,
                text="• " + line,
                fg=MUTED,
                bg=PANEL,
                font=("Segoe UI", 9)
            ).pack(anchor="w", padx=18, pady=4)

        right = self.panel(
            grid,
            "Recent findings",
            "Resultados da última análise"
        )
        right.pack(side="left", fill="both", expand=True)

        if not self.last_results:
            tk.Label(
                right,
                text="No scan data yet",
                fg=MUTED,
                bg=PANEL,
                font=("Segoe UI", 12)
            ).pack(anchor="center", expand=True, pady=55)
        else:
            for item in self.last_results[:7]:
                alerts = item.get("alerts", [])
                color = RED if alerts else GREEN
                label = Path(item["path"]).name
                label += " • ALERT" if alerts else " • no indicators"

                tk.Label(
                    right,
                    text=label,
                    fg=color,
                    bg=PANEL,
                    font=("Segoe UI", 9)
                ).pack(anchor="w", padx=16, pady=7)

    def start_full_scan(self):
        if not messagebox.askyesno(
            "Pink Cyber - Full PC Scan",
            "O Pink Cyber vai analisar unidades locais acessíveis. "
            "A análise pode levar bastante tempo. Nenhum arquivo será "
            "alterado durante a varredura.\n\nDeseja continuar?"
        ):
            return

        self.scan_cancel.clear()
        self.clear()

        self.heading(
            "Full PC scan",
            "ANÁLISE DE UNIDADES LOCAIS • SOMENTE LEITURA"
        )

        panel = self.panel(
            self.content,
            "System-wide analysis",
            "Pastas protegidas podem ser ignoradas por falta de permissão."
        )
        panel.pack(fill="x", pady=8)

        progress = ttk.Progressbar(panel, mode="indeterminate")
        progress.pack(fill="x", padx=18, pady=18)
        progress.start(12)

        detail = tk.StringVar(value="Preparando unidades locais...")

        tk.Label(
            panel,
            textvariable=detail,
            fg=MUTED,
            bg=PANEL
        ).pack(anchor="w", padx=18, pady=(0, 12))

        self.action_button(
            panel,
            "CANCEL SCAN",
            self.scan_cancel.set,
            False
        ).pack(anchor="w", padx=18, pady=(0, 16))

        self.status.set("Full PC scan em andamento...")

        def on_progress(count, current):
            self.root.after(
                0,
                lambda: detail.set(
                    f"{count:,} arquivos analisados • {current}"
                )
            )

        def worker():
            try:
                result = scan_system(on_progress, self.scan_cancel)

                result["results"] = [
                    assess_existing_result(item)
                    for item in result.get("results", [])
                ]

                report = Path.home() / "PinkCyber_Full_System_Report.json"

                report.write_text(
                    json.dumps(result, indent=2, ensure_ascii=False),
                    encoding="utf-8"
                )

                self.last_results = result["results"]

                self.root.after(
                    0,
                    lambda: (
                        progress.stop(),
                        self.show_full_scan_results(result, report)
                    )
                )

            except Exception as exc:
                self.root.after(
                    0,
                    lambda: (
                        progress.stop(),
                        messagebox.showerror("Pink Cyber", str(exc)),
                        self.show_dashboard()
                    )
                )

        threading.Thread(target=worker, daemon=True).start()

    def show_full_scan_results(self, result, report):
        self.clear()
        summary = result["summary"]

        self.heading(
            "Full PC scan results",
            f"{summary['files_scanned']:,} ARQUIVOS ANALISADOS • "
            f"{summary['alerts']} ITENS COM INDICADORES"
        )

        panel = self.panel(
            self.content,
            "Detection findings",
            "Selecione itens para isolar. O Pink Cyber não apaga arquivos."
        )
        panel.pack(fill="both", expand=True)

        tree = ttk.Treeview(
            panel,
            columns=("level", "name", "path", "reason"),
            show="headings"
        )

        columns = [
            ("level", "CLASSIFICATION", 130),
            ("name", "FILE", 190),
            ("path", "LOCATION", 470),
            ("reason", "DETECTION EVIDENCE", 360)
        ]

        for col, label, width in columns:
            tree.heading(col, text=label)
            tree.column(col, width=width, anchor="w")

        tree.pack(fill="both", expand=True, padx=12, pady=12)

        self.finding_paths = {}

        for item in result["results"]:
            alerts = item.get("alerts", [])

            if not alerts:
                continue

            severities = {
                alert.get("severity") for alert in alerts
            }

            level = (
                "MALICIOUS?"
                if "high" in severities
                else "SUSPICIOUS"
                if "medium" in severities
                else "REVIEW"
            )

            assessment = item.get("ai_assessment", {})

            reason = (
                f"Kitty AI {assessment.get('verdict', 'review')} "
                f"({assessment.get('score', 0)}/100): "
                + "; ".join(
                    alert.get("message", "")
                    for alert in alerts[:2]
                )
            )

            iid = tree.insert(
                "",
                "end",
                values=(
                    level,
                    Path(item["path"]).name,
                    item["path"],
                    reason
                )
            )

            self.finding_paths[iid] = item["path"]

        controls = tk.Frame(panel, bg=PANEL)
        controls.pack(fill="x", padx=12, pady=(0, 12))

        self.action_button(
            controls,
            "ISOLATE SELECTED FILES",
            lambda: self.isolate_selected(tree)
        ).pack(side="left", padx=(0, 8))

        self.action_button(
            controls,
            "OPEN QUARANTINE",
            self.show_quarantine,
            False
        ).pack(side="left")

        if not self.finding_paths:
            tk.Label(
                panel,
                text="Nenhum indicador encontrado. Isso não garante "
                     "que o PC esteja livre de malware.",
                fg=MUTED,
                bg=PANEL
            ).pack(anchor="w", padx=16, pady=8)

        self.status.set(
            f"Concluído • {summary['files_scanned']:,} arquivos • "
            f"{summary['alerts']} indicadores • relatório: {report}"
        )

    def isolate_selected(self, tree):
        selected = tree.selection()

        if not selected:
            messagebox.showinfo(
                "Pink Cyber",
                "Selecione um ou mais arquivos na lista."
            )
            return

        paths = [
            self.finding_paths[iid]
            for iid in selected
            if iid in self.finding_paths
        ]

        if not messagebox.askyesno(
            "Confirmar quarentena",
            f"Isolar {len(paths)} arquivo(s)?\n\n"
            "Os arquivos serão movidos para a quarentena, não apagados."
        ):
            return

        moved = 0
        errors = []

        for path in paths:
            try:
                quarantine_file(path)
                moved += 1
            except Exception as exc:
                errors.append(f"{Path(path).name}: {exc}")

        message = f"{moved} arquivo(s) isolado(s)."

        if errors:
            message += "\n\nNão foi possível isolar:\n"
            message += "\n".join(errors[:8])

        messagebox.showinfo("Pink Cyber - Quarentena", message)
        self.show_quarantine()

    def show_quarantine(self):
        self.clear()

        self.heading(
            "Quarantine center",
            "ARQUIVOS ISOLADOS • RESTAURAÇÃO DISPONÍVEL"
        )

        panel = self.panel(
            self.content,
            "Isolated files",
            "Os arquivos permanecem no computador, fora do local original."
        )
        panel.pack(fill="both", expand=True)

        tree = ttk.Treeview(
            panel,
            columns=("name", "original", "hash", "date"),
            show="headings"
        )

        columns = [
            ("name", "QUARANTINED FILE", 180),
            ("original", "ORIGINAL LOCATION", 470),
            ("hash", "SHA-256", 300),
            ("date", "DATE", 180)
        ]

        for col, label, width in columns:
            tree.heading(col, text=label)
            tree.column(col, width=width, anchor="w")

        tree.pack(fill="both", expand=True, padx=12, pady=12)

        entries = list_quarantined()
        ids = {}

        for item in entries:
            iid = tree.insert(
                "",
                "end",
                values=(
                    Path(item["original_path"]).name,
                    item["original_path"],
                    item["sha256"],
                    item["quarantined_at"][:19].replace("T", " ")
                )
            )
            ids[iid] = item["id"]

        def restore_selected():
            selection = tree.selection()

            if not selection:
                messagebox.showinfo(
                    "Pink Cyber",
                    "Selecione um arquivo para restaurar."
                )
                return

            if not messagebox.askyesno(
                "Restaurar arquivo",
                "Restaurar ao caminho original? "
                "Faça isso somente se confiar no arquivo."
            ):
                return

            ok = 0
            errors = []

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

        self.action_button(
            panel,
            "RESTORE SELECTED",
            restore_selected
        ).pack(anchor="w", padx=12, pady=(0, 12))

        self.status.set(f"{len(entries)} arquivo(s) na quarentena")

    def choose_scan(self):
        path = filedialog.askdirectory(
            title="Selecione uma pasta para analisar"
        )

        if not path:
            path = filedialog.askopenfilename(
                title="Ou selecione um arquivo"
            )

        if path:
            self.run_scan(path)

    def run_scan(self, path):
        self.clear()

        self.heading("Scanning in progress", path)

        box = self.panel(
            self.content,
            "Analysis engine",
            "Lendo arquivos e calculando SHA-256. Nenhum arquivo será alterado."
        )
        box.pack(fill="x", pady=8)

        progress = ttk.Progressbar(
            box,
            mode="determinate",
            maximum=100
        )
        progress.pack(fill="x", padx=18, pady=18)

        detail = tk.StringVar(value="Preparando análise...")

        tk.Label(
            box,
            textvariable=detail,
            fg=MUTED,
            bg=PANEL
        ).pack(anchor="w", padx=18, pady=(0, 16))

        self.status.set("Análise em andamento...")

        def on_progress(index, total, current):
            self.root.after(
                0,
                lambda: (
                    progress.configure(
                        value=(index / max(total, 1)) * 100
                    ),
                    detail.set(f"{index}/{total} • {current.name}")
                )
            )

        def worker():
            try:
                result = scan_path(Path(path), on_progress)

                result["results"] = [
                    assess_existing_result(item)
                    for item in result.get("results", [])
                ]

                report = Path.home() / "PinkCyber_Report.json"

                report.write_text(
                    json.dumps(result, indent=2, ensure_ascii=False),
                    encoding="utf-8"
                )

                self.last_results = result["results"]

                self.root.after(
                    0,
                    lambda: self.scan_done(result, report)
                )

            except Exception as exc:
                self.root.after(
                    0,
                    lambda: (
                        messagebox.showerror("Pink Cyber", str(exc)),
                        self.show_dashboard()
                    )
                )

        threading.Thread(target=worker, daemon=True).start()

    def scan_done(self, result, report):
        summary = result["summary"]

        self.status.set(
            f"Concluído • {summary['files_scanned']} arquivos • "
            f"{summary['alerts']} alertas"
        )

        messagebox.showinfo(
            "Pink Cyber - Scan concluído",
            f"Arquivos analisados: {summary['files_scanned']}\n"
            f"Alertas: {summary['alerts']}\n"
            f"Relatório: {report}"
        )

        self.show_dashboard()

    def show_processes(self):
        self.clear()

        self.heading(
            "Process inventory",
            "LISTA INFORMATIVA • O PINK CYBER NÃO ENCERRA PROCESSOS"
        )

        panel = self.panel(
            self.content,
            "Running processes",
            "Processos visíveis para a conta atual"
        )
        panel.pack(fill="both", expand=True)

        tree = ttk.Treeview(
            panel,
            columns=("pid", "name", "path"),
            show="headings"
        )

        for col, label, width in [
            ("pid", "PID", 90),
            ("name", "PROCESS", 230),
            ("path", "EXECUTABLE PATH", 650)
        ]:
            tree.heading(col, text=label)
            tree.column(col, width=width)

        tree.pack(fill="both", expand=True, padx=12, pady=12)

        def worker():
            data = list_processes()

            def fill():
                for process in data:
                    tree.insert(
                        "",
                        "end",
                        values=(
                            process["pid"],
                            process["name"],
                            process["executable"] or "Access unavailable"
                        )
                    )

                self.status.set(f"{len(data)} processos listados")

            self.root.after(0, fill)

        threading.Thread(target=worker, daemon=True).start()

    def show_monitor(self):
        self.clear()

        self.heading(
            "Live folder monitor",
            "OBSERVA CRIAÇÃO E MODIFICAÇÃO DE ARQUIVOS EM UMA PASTA"
        )

        panel = self.panel(
            self.content,
            "Monitoring console",
            "O monitoramento não bloqueia nem modifica arquivos"
        )
        panel.pack(fill="both", expand=True)

        log = tk.Text(
            panel,
            bg="#0d0d13",
            fg=PINK2,
            insertbackground=TEXT,
            relief="flat",
            height=18,
            font=("Consolas", 9)
        )
        log.pack(fill="both", expand=True, padx=14, pady=14)

        def start():
            folder = filedialog.askdirectory(
                title="Escolha a pasta para monitorar"
            )

            if not folder:
                return

            try:
                self.stop_monitor()

                def event_callback(kind, result):
                    def add():
                        log.insert(
                            "end",
                            f"[{kind}] {result['path']}\n"
                        )

                        for alert in result["alerts"]:
                            log.insert(
                                "end",
                                f"   ALERTA {alert['severity'].upper()}: "
                                f"{alert['message']}\n"
                            )

                        log.see("end")

                    self.root.after(0, add)

                self.observer = start_monitor(
                    folder,
                    event_callback
                )

                log.insert("end", f"Monitorando: {folder}\n")
                self.status.set("Monitoramento ativo")

            except Exception as exc:
                messagebox.showerror("Pink Cyber", str(exc))

        controls = tk.Frame(panel, bg=PANEL)
        controls.pack(fill="x", padx=14, pady=(0, 14))

        self.action_button(
            controls,
            "START / CHANGE FOLDER",
            start
        ).pack(side="left", padx=(0, 8))

        self.action_button(
            controls,
            "STOP MONITOR",
            self.stop_monitor,
            False
        ).pack(side="left")

    def stop_monitor(self):
        if self.observer:
            handler = getattr(
                self.observer,
                "pink_cyber_handler",
                None
            )

            self.observer.stop()
            self.observer.join(timeout=2)

            if handler:
                handler.close()

            self.observer = None
            self.status.set("Monitoramento parado")

    def show_about(self):
        self.clear()

        self.heading(
            "About Pink Cyber",
            "INDEPENDENT EXPERIMENTAL FILE ANALYSIS ENGINE"
        )

        panel = self.panel(
            self.content,
            "Pink Cyber 4.0 — Security Preview",
            "Projeto experimental com interface desktop."
        )
        panel.pack(fill="x")

        lines = [
            "• SHA-256: calcula a impressão digital dos arquivos.",
            "• YARA: executa regras locais quando o módulo está disponível.",
            "• Heurísticas: sinaliza padrões simples.",
            "• Processos: apenas inventário; nenhum processo é encerrado.",
            "• Monitor: observa eventos em pastas escolhidas.",
            "• Kitty AI: triagem baseada em evidências locais; não é IA treinada.",
            "• Relatórios: salva PinkCyber_Report.json na pasta do usuário."
        ]

        for line in lines:
            tk.Label(
                panel,
                text=line,
                fg=MUTED,
                bg=PANEL,
                font=("Segoe UI", 10)
            ).pack(anchor="w", padx=18, pady=7)

        tk.Label(
            panel,
            text="IMPORTANTE: monitoramento limitado às pastas escolhidas.",
            fg=RED,
            bg=PANEL,
            font=("Segoe UI", 9, "bold")
        ).pack(anchor="w", padx=18, pady=16)

    def close(self):
        if self._rain_job:
            self.root.after_cancel(self._rain_job)
            self._rain_job = None

        self.stop_monitor()
        self.root.destroy()


def main():
    root = tk.Tk()
    app = PinkCyberApp(root)

    root.protocol("WM_DELETE_WINDOW", app.close)
    root.mainloop()
