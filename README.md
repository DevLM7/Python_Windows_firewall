# 🔥 Personal Firewall Using Python

## 📌 Project Overview
This project is a **Personal Firewall** designed and implemented in **Python**.  
It monitors network traffic in real-time, lets users **view active connections**, and easily **block or unblock IP addresses and ports** through a simple **Graphical User Interface (GUI)**.

---

## 🎯 Problem Statement
In today’s digital world, network security is critical. Users often lack technical tools to control suspicious network connections easily.  
This project aims to provide a **user-friendly firewall** that allows non-technical users to monitor their system’s network activity and block unwanted connections with just a few clicks.

---

## ⚙️ Features

✅ Real-time monitoring of network packets using **Scapy**  
✅ Easy-to-use **GUI** built with **ttkbootstrap** for modern look & feel  
✅ View active ports and IP addresses in use  
✅ Block or unblock **specific IP addresses** with one click  
✅ Block or unblock **specific ports** with one click  
✅ Uses **Windows Firewall** rules (`netsh`) for actual blocking  
✅ Multi-threaded — the GUI stays responsive while monitoring traffic

---

## 🖥️ How to Run

1️⃣ **Clone or download** this repository.

2️⃣ **Install Python requirements:**  
```bash
pip install -r requirements.txt
