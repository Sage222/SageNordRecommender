#!/usr/bin/env python3
"""
NordVPN Recommended Server Finder (WireGuard)
----------------------------------------------
A small Tkinter GUI that queries NordVPN's public recommendations API
for the best-rated WireGuard/UDP server in a chosen country, and
displays the result in an easy-to-copy column view.

Equivalent to:
  Invoke-RestMethod -Uri "https://api.nordvpn.com/v1/servers/recommendations?
      filters[servers_technologies][identifier]=wireguard_udp&
      filters[country_id]=<ID>&limit=1"

Requires: requests  (pip install requests)
Tkinter ships with standard CPython on Windows/macOS/most Linux distros.
"""

import json
import threading
import tkinter as tk
from tkinter import ttk, messagebox

import requests

API_URL = "https://api.nordvpn.com/v1/servers/recommendations"

# Country name -> NordVPN country_id
# (Source: NordVPN public /v1/servers/countries endpoint)
COUNTRIES = {
    "Australia": 13,
    "Canada": 38,
    "Indonesia": 101,
    "Mexico": 140,
    "New Zealand": 156,
    "Singapore": 195,
    "United States": 228,
}


class NordVpnApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("NordVPN Recommended Server Finder")
        self.geometry("780x580")
        self.minsize(660, 480)

        self._build_ui()

    # ------------------------------------------------------------------ UI
    def _build_ui(self):
        pad = {"padx": 10, "pady": 8}

        top = ttk.Frame(self)
        top.pack(fill="x", **pad)

        ttk.Label(top, text="Country:", font=("Segoe UI", 10, "bold")).pack(side="left")

        self.country_var = tk.StringVar(value="Australia")
        self.country_combo = ttk.Combobox(
            top,
            textvariable=self.country_var,
            values=list(COUNTRIES.keys()),
            state="readonly",
            width=20,
        )
        self.country_combo.pack(side="left", padx=(6, 20))

        self.start_btn = ttk.Button(top, text="Start", command=self.on_start)
        self.start_btn.pack(side="left")

        self.copy_btn = ttk.Button(top, text="Copy All", command=self.copy_all)
        self.copy_btn.pack(side="left", padx=(6, 0))

        self.copy_hostkey_btn = ttk.Button(
            top, text="Copy Hostname + Key + IP", command=self.copy_hostname_and_key
        )
        self.copy_hostkey_btn.pack(side="left", padx=(6, 0))

        self.status_var = tk.StringVar(value="Idle")
        ttk.Label(top, textvariable=self.status_var, foreground="gray").pack(
            side="right"
        )

        # Result table (Field / Value) -- easy to select + copy
        table_frame = ttk.Frame(self)
        table_frame.pack(fill="both", expand=True, padx=10, pady=(0, 8))

        columns = ("field", "value")
        self.tree = ttk.Treeview(
            table_frame, columns=columns, show="headings", selectmode="extended"
        )
        self.tree.heading("field", text="Field")
        self.tree.heading("value", text="Value")
        self.tree.column("field", width=180, anchor="w")
        self.tree.column("value", width=520, anchor="w")

        vsb = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

        self.tree.bind("<Control-c>", self._copy_selection)

        # Raw JSON box
        ttk.Label(self, text="Raw JSON response:").pack(anchor="w", padx=10)
        self.raw_text = tk.Text(self, height=10, wrap="word", font=("Consolas", 9))
        self.raw_text.pack(fill="both", expand=False, padx=10, pady=(0, 10))

    # -------------------------------------------------------------- Logic
    def on_start(self):
        country_name = self.country_var.get()
        country_id = COUNTRIES.get(country_name)
        if country_id is None:
            messagebox.showerror("Error", "Please select a valid country.")
            return

        self.start_btn.config(state="disabled")
        self.status_var.set(f"Querying NordVPN for {country_name}...")
        for row in self.tree.get_children():
            self.tree.delete(row)
        self.raw_text.delete("1.0", "end")

        thread = threading.Thread(
            target=self._fetch_server, args=(country_id, country_name), daemon=True
        )
        thread.start()

    def _fetch_server(self, country_id, country_name):
        params = {
            "filters[servers_technologies][identifier]": "wireguard_udp",
            "filters[country_id]": country_id,
            "limit": 1,
        }
        try:
            resp = requests.get(API_URL, params=params, timeout=15)
            resp.raise_for_status()
            data = resp.json()
        except requests.RequestException as exc:
            self.after(0, self._on_error, str(exc))
            return
        except json.JSONDecodeError as exc:
            self.after(0, self._on_error, f"Invalid JSON response: {exc}")
            return

        self.after(0, self._on_success, data, country_name)

    def _on_error(self, message):
        self.status_var.set("Error")
        self.start_btn.config(state="normal")
        messagebox.showerror("Request failed", message)

    def _on_success(self, data, country_name):
        self.start_btn.config(state="normal")

        if not data:
            self.status_var.set(f"No servers found for {country_name}")
            messagebox.showwarning(
                "No results", f"NordVPN returned no servers for {country_name}."
            )
            return

        server = data[0]
        rows = self._extract_fields(server)

        for field, value in rows:
            self.tree.insert("", "end", values=(field, value))

        self.raw_text.insert("1.0", json.dumps(data, indent=2))
        self.status_var.set(f"Done — {country_name}: {server.get('hostname', 'n/a')}")

    @staticmethod
    def _extract_fields(server: dict) -> list:
        """Flatten the interesting parts of a server record into (field, value) rows."""
        rows = []

        rows.append(("Name", server.get("name", "")))
        rows.append(("Hostname", server.get("hostname", "")))
        rows.append(("Station (IP)", server.get("station", "")))
        rows.append(("Load (%)", server.get("load", "")))
        rows.append(("Status", server.get("status", "")))

        locations = server.get("locations") or []
        if locations:
            country = locations[0].get("country", {}) or {}
            city = country.get("city", {}) or {}
            rows.append(("Country", country.get("name", "")))
            rows.append(("City", city.get("name", "")))

        # Pull WireGuard public key + technology names
        technologies = server.get("technologies") or []
        tech_names = []
        for tech in technologies:
            identifier = tech.get("identifier", "")
            tech_names.append(identifier or tech.get("name", ""))
            if identifier == "wireguard_udp":
                metadata = tech.get("metadata") or []
                for meta in metadata:
                    if meta.get("name") == "public_key":
                        rows.append(("Public Key", meta.get("value", "")))
        if tech_names:
            rows.append(("Technologies", ", ".join(t for t in tech_names if t)))

        groups = server.get("groups") or []
        if groups:
            rows.append(("Groups", ", ".join(g.get("title", "") for g in groups)))

        # Handy ready-to-use endpoint line for WireGuard configs
        hostname = server.get("hostname", "")
        if hostname:
            rows.append(("Endpoint (:51820)", f"{hostname}:51820"))

        return rows

    def _get_row_value(self, field_name: str) -> str:
        """Look up the value currently shown for a given field label."""
        for item in self.tree.get_children():
            field, value = self.tree.item(item, "values")
            if field == field_name:
                return value
        return ""

    # -------------------------------------------------------------- Copy
    def _copy_selection(self, _event=None):
        selected = self.tree.selection()
        if not selected:
            return
        lines = []
        for item in selected:
            field, value = self.tree.item(item, "values")
            lines.append(f"{field}: {value}")
        self.clipboard_clear()
        self.clipboard_append("\n".join(lines))

    def copy_all(self):
        rows = self.tree.get_children()
        if not rows:
            messagebox.showinfo("Nothing to copy", "Run a query first.")
            return
        lines = []
        for item in rows:
            field, value = self.tree.item(item, "values")
            lines.append(f"{field}: {value}")
        self.clipboard_clear()
        self.clipboard_append("\n".join(lines))
        self.status_var.set("Copied result to clipboard")

    def copy_hostname_and_key(self):
        if not self.tree.get_children():
            messagebox.showinfo("Nothing to copy", "Run a query first.")
            return

        hostname = self._get_row_value("Hostname")
        public_key = self._get_row_value("Public Key")
        station_ip = self._get_row_value("Station (IP)")

        if not hostname or not public_key or not station_ip:
            messagebox.showwarning(
                "Missing data",
                "Could not find hostname, public key, and station IP all in the result.",
            )
            return

        text = (
            f"Hostname: {hostname}\n"
            f"Public Key: {public_key}\n"
            f"Station IP: {station_ip}"
        )
        self.clipboard_clear()
        self.clipboard_append(text)
        self.status_var.set("Copied hostname + public key + station IP to clipboard")


if __name__ == "__main__":
    app = NordVpnApp()
    app.mainloop()
