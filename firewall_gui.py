import tkinter as tk
from tkinter import simpledialog, messagebox
from threading import Thread
import subprocess
from scapy.all import sniff, IP, TCP, UDP
import ttkbootstrap as tb
from ttkbootstrap.constants import *

blocked_ips = []
blocked_ports = []
active_ip_rules = set()
active_port_rules = set()
connections = set()

def block_ip(ip):
    if ip in active_ip_rules:
        return
    subprocess.run(
        ["netsh", "advfirewall", "firewall", "add", "rule",
         f"name=BlockIP_{ip}",
         "dir=out",
         "action=block",
         f"remoteip={ip}"],
        shell=True
    )
    active_ip_rules.add(ip)
    if ip not in blocked_ips:
        blocked_ips.append(ip)
    refresh_block_lists()
    messagebox.showinfo("Blocked", f"Blocked IP: {ip}")

def unblock_ip(ip):
    subprocess.run(
        ["netsh", "advfirewall", "firewall", "delete", "rule",
         f"name=BlockIP_{ip}"],
        shell=True
    )
    active_ip_rules.discard(ip)
    if ip in blocked_ips:
        blocked_ips.remove(ip)
    refresh_block_lists()
    messagebox.showinfo("Unblocked", f"Unblocked IP: {ip}")

def block_port(port):
    if port in active_port_rules:
        return
    subprocess.run(
        ["netsh", "advfirewall", "firewall", "add", "rule",
         f"name=BlockPort_{port}",
         "dir=out",
         "action=block",
         "protocol=TCP",
         f"localport={port}"],
        shell=True
    )
    active_port_rules.add(port)
    if port not in blocked_ports:
        blocked_ports.append(port)
    refresh_block_lists()
    messagebox.showinfo("Blocked", f"Blocked Port: {port}")

def unblock_port(port):
    subprocess.run(
        ["netsh", "advfirewall", "firewall", "delete", "rule",
         f"name=BlockPort_{port}"],
        shell=True
    )
    active_port_rules.discard(port)
    if port in blocked_ports:
        blocked_ports.remove(port)
    refresh_block_lists()
    messagebox.showinfo("Unblocked", f"Unblocked Port: {port}")

def process_packet(packet):
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        if TCP in packet or UDP in packet:
            src_port = packet[TCP].sport if TCP in packet else packet[UDP].sport
            dst_port = packet[TCP].dport if TCP in packet else packet[UDP].dport
            conn = (src_ip, src_port, dst_ip, dst_port)
            if conn not in connections:
                connections.add(conn)
                tree.insert('', 'end', values=conn)
            if dst_ip in blocked_ips:
                block_ip(dst_ip)
            if dst_port in blocked_ports:
                block_port(dst_port)

def start_sniffer():
    sniff(prn=process_packet, store=0)

def manual_block_ip():
    ip = simpledialog.askstring("Block IP", "Enter IP to block:")
    if ip:
        block_ip(ip)

def manual_unblock_ip():
    selection = ip_listbox.curselection()
    if selection:
        ip = ip_listbox.get(selection[0])
        unblock_ip(ip)

def manual_block_port():
    port = simpledialog.askinteger("Block Port", "Enter Port to block:")
    if port:
        block_port(port)

def manual_unblock_port():
    selection = port_listbox.curselection()
    if selection:
        port = int(port_listbox.get(selection[0]))
        unblock_port(port)

def block_selected_connection():
    selected = tree.focus()
    if not selected:
        return
    item = tree.item(selected)['values']
    _, _, dst_ip, dst_port = item
    block_ip(dst_ip)
    block_port(dst_port)

def refresh_block_lists():
    ip_listbox.delete(0, tk.END)
    for ip in blocked_ips:
        ip_listbox.insert(tk.END, ip)
    port_listbox.delete(0, tk.END)
    for port in blocked_ports:
        port_listbox.insert(tk.END, port)

root = tb.Window(themename="cyborg")
root.title("Personal Firewall")

frame = tb.Frame(root, padding=20)
frame.pack(padx=20, pady=20)

tb.Label(frame, text="🔥 Personal Firewall", bootstyle="info inverse", font=("Segoe UI", 16, "bold")).grid(row=0, column=0, columnspan=4, pady=(0, 20))

tree = tb.Treeview(frame, columns=('Src IP', 'Src Port', 'Dst IP', 'Dst Port'), show='headings', height=10, bootstyle="success")
for col in ('Src IP', 'Src Port', 'Dst IP', 'Dst Port'):
    tree.heading(col, text=col)
    tree.column(col, width=140)
tree.grid(row=1, column=0, columnspan=4, pady=10)

tb.Button(frame, text="Block Selected Connection", bootstyle="danger outline", command=block_selected_connection).grid(row=2, column=0, columnspan=4, pady=10)

tb.Label(frame, text="Blocked IPs", bootstyle="primary inverse", font=("Segoe UI", 12, "bold")).grid(row=3, column=0, sticky="w")
ip_listbox = tk.Listbox(frame, height=6, width=30, bg="#222", fg="white")
ip_listbox.grid(row=4, column=0, padx=5, pady=5)
tb.Button(frame, text="Block IP", bootstyle="warning", command=manual_block_ip).grid(row=5, column=0, pady=5, sticky="we")
tb.Button(frame, text="Unblock IP", bootstyle="success", command=manual_unblock_ip).grid(row=6, column=0, pady=5, sticky="we")

tb.Label(frame, text="Blocked Ports", bootstyle="primary inverse", font=("Segoe UI", 12, "bold")).grid(row=3, column=1, sticky="w")
port_listbox = tk.Listbox(frame, height=6, width=30, bg="#222", fg="white")
port_listbox.grid(row=4, column=1, padx=5, pady=5)
tb.Button(frame, text="Block Port", bootstyle="warning", command=manual_block_port).grid(row=5, column=1, pady=5, sticky="we")
tb.Button(frame, text="Unblock Port", bootstyle="success", command=manual_unblock_port).grid(row=6, column=1, pady=5, sticky="we")

refresh_block_lists()

sniffer_thread = Thread(target=start_sniffer, daemon=True)
sniffer_thread.start()

root.mainloop()
