import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import pandas as pd
import numpy as np
import re
import csv
import os
import urllib.request
import json
from collections import defaultdict, deque
from datetime import datetime

# -------------------------------------------------
# FILE LOCATIONS
# -------------------------------------------------

BASE_FOLDER = r"D:\python\Cybersecurity_Log_Monitor"

USER_FILE = os.path.join(BASE_FOLDER, "users.csv")
EVENT_FILE = os.path.join(BASE_FOLDER, "security_events.csv")
REPORT_FILE = os.path.join(BASE_FOLDER, "security_report.csv")
LOGIN_FILE = os.path.join(BASE_FOLDER, "login_logs.csv")

# -------------------------------------------------
# REGULAR EXPRESSIONS
# -------------------------------------------------

IP_PATTERN = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'

LOG_PATTERN = re.compile(
    r'(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+'
    r'(\S+)\s+'
    r'((?:\d{1,3}\.){3}\d{1,3})\s+'
    r'(SUCCESS|FAILED)',
    re.IGNORECASE
)

# -------------------------------------------------
# DATA STRUCTURES
# -------------------------------------------------

login_history = []
security_events = []
user_accounts = {}

alert_queue = deque()
failed_attempts = defaultdict(int)
detected_event_keys = set()

LOGIN_COLUMNS = ["Timestamp", "Username", "IP", "Status"]
EVENT_COLUMNS = ["Timestamp", "Username", "IP", "Event", "Severity"]

# -------------------------------------------------
# FILE INITIALIZATION
# -------------------------------------------------

def initialize_files():
    os.makedirs(BASE_FOLDER, exist_ok=True)

    if not os.path.exists(USER_FILE):
        with open(USER_FILE, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["Username", "Role"])

    if not os.path.exists(EVENT_FILE):
        with open(EVENT_FILE, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(EVENT_COLUMNS)

    if not os.path.exists(LOGIN_FILE):
        with open(LOGIN_FILE, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(LOGIN_COLUMNS)

    
    load_users()
    load_old_events()

# Load previously saved login records
    try:
        with open(LOGIN_FILE, "r", newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)

            for row in reader:
                if (
                    row.get("Username")
                   and row.get("IP")
                    and row.get("Status")
                    and row.get("Timestamp")
               ):
                    login_history.append(row)

        # Detect threats from old records
        detect_threats()

    except (OSError, csv.Error) as e:
        messagebox.showerror("Login File Error", str(e))

    

    


def load_users():
    user_accounts.clear()

    try:
        with open(USER_FILE, "r", newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                username = (row.get("Username") or "").strip()
                if username:
                    user_accounts[username] = (row.get("Role") or "User").strip()

    except (OSError, csv.Error) as e:
        messagebox.showerror("File Error", str(e))


def load_old_events():
    security_events.clear()
    detected_event_keys.clear()

    try:
        with open(EVENT_FILE, "r", newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                security_events.append(row)
                event = row.get("Event", "")
                username = row.get("Username", "")
                ip = row.get("IP", "")
                detected_event_keys.add((event, username, ip))

    except (OSError, csv.Error):
        pass


# -------------------------------------------------
# VALIDATE IP ADDRESS
# -------------------------------------------------

def valid_ip(ip):
    if not re.fullmatch(IP_PATTERN, ip):
        return False

    try:
        parts = ip.split(".")
        return len(parts) == 4 and all(
            0 <= int(part) <= 255 for part in parts
        )
    except ValueError:
        return False

def save_login_record(record):
    file_exists = os.path.exists(LOGIN_FILE)

    with open(LOGIN_FILE, "a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=LOGIN_COLUMNS
        )

        if not file_exists or os.path.getsize(LOGIN_FILE) == 0:
            writer.writeheader()

        writer.writerow(record)



# -------------------------------------------------
# SECURITY EVENT MANAGEMENT
# -------------------------------------------------

def add_event(timestamp, username, ip, event, severity):
    key = (event, username, ip)

    # Avoid writing the same alert repeatedly.
    if key in detected_event_keys:
        return

    record = {
        "Timestamp": timestamp,
        "Username": username,
        "IP": ip,
        "Event": event,
        "Severity": severity
    }

    try:
        with open(EVENT_FILE, "a", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=EVENT_COLUMNS)
            writer.writerow(record)

        security_events.append(record)
        alert_queue.append(record)
        detected_event_keys.add(key)

    except OSError as e:
        messagebox.showerror("Save Error", str(e))



def detect_threats():
    failed_by_ip = defaultdict(list)

    for record in login_history:
        if record["Status"].upper() == "FAILED":
            failed_by_ip[record["IP"]].append(record)

    for ip, records in failed_by_ip.items():

        count = len(records)
        latest = records[-1]

        if count >= 5:
            add_event(
                latest["Timestamp"],
                "Multiple Users",
                ip,
                "5 failed login attempts",
                "HIGH"
            )

        elif count >= 3:
            add_event(
                latest["Timestamp"],
                "Multiple Users",
                ip,
                "3 failed login attempts",
                "WARNING"
            )

    # Detect unknown usernames
    for record in login_history:
        if (
            record["Username"] not in user_accounts
            and record["Status"].upper() == "FAILED"
        ):
            add_event(
                record["Timestamp"],
                record["Username"],
                record["IP"],
                "Failed login by unknown username",
                "WARNING"
            )

# -------------------------------------------------
# READ LOG FILES
# -------------------------------------------------

def read_text_file(filepath):
    records = []
    invalid = 0

    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            match = LOG_PATTERN.search(line)

            if match:
                timestamp, username, ip, status = match.groups()
                records.append({
                    "Timestamp": timestamp,
                    "Username": username,
                    "IP": ip,
                    "Status": status.upper()
                })
            elif line.strip():
                invalid += 1

    return records, invalid


def read_csv_file(filepath):
    records = []
    invalid = 0
    df = pd.read_csv(filepath)

    required = LOGIN_COLUMNS
    if not all(column in df.columns for column in required):
        raise ValueError(
            "CSV must contain Timestamp, Username, IP and Status columns."
        )

    for _, row in df.iterrows():
        if row[required].isna().any():
            invalid += 1
            continue

        records.append({
            "Timestamp": str(row["Timestamp"]).strip(),
            "Username": str(row["Username"]).strip(),
            "IP": str(row["IP"]).strip(),
            "Status": str(row["Status"]).strip().upper()
        })

    return records, invalid


def validate_records(records):
    valid_records = []
    invalid = 0

    for record in records:
        if (
            not record["Username"]
            or not valid_ip(record["IP"])
            or record["Status"] not in ["SUCCESS", "FAILED"]
        ):
            invalid += 1
            continue

        try:
            datetime.strptime(
                record["Timestamp"], "%Y-%m-%d %H:%M:%S"
            )
        except ValueError:
            invalid += 1
            continue

        valid_records.append(record)

    return valid_records, invalid


def process_logs():
    global login_history, failed_attempts

    filepath = filedialog.askopenfilename(
        title="Select System Log File",
        filetypes=[
            ("Log Files", "*.txt *.csv"),
            ("Text Files", "*.txt"),
            ("CSV Files", "*.csv")
        ]
    )

    if not filepath:
        return

    try:
        if filepath.lower().endswith(".txt"):
            records, invalid = read_text_file(filepath)
        elif filepath.lower().endswith(".csv"):
            records, invalid = read_csv_file(filepath)
        else:
            messagebox.showerror("Invalid File", "Select a TXT or CSV file.")
            return

        valid_records, invalid_records = validate_records(records)
        invalid += invalid_records

        if not valid_records:
            messagebox.showwarning(
                "No Valid Data",
                "No valid login records were found in the selected file."
            )
            return

        # The selected file becomes the current login history.
        login_history = valid_records
        failed_attempts = defaultdict(int)

        for record in login_history:
            if record["Status"] == "FAILED":
                failed_attempts[record["IP"]] += 1

        detect_threats()
        display_records()

        messagebox.showinfo(
            "Log Processing Complete",
            f"Valid records: {len(login_history)}\n"
            f"Invalid records: {invalid}"
        )

    except FileNotFoundError:
        messagebox.showerror("Missing File", "The selected file does not exist.")
    except (pd.errors.EmptyDataError, pd.errors.ParserError):
        messagebox.showerror(
            "CSV Error", "The CSV file is empty or incorrectly formatted."
        )
    except (OSError, UnicodeError, ValueError) as e:
        messagebox.showerror("Processing Error", str(e))


# -------------------------------------------------
# ADD LOGIN RECORD DIRECTLY THROUGH GUI
# -------------------------------------------------

def add_login_record():

    username = login_username_entry.get().strip()
    ip = login_ip_entry.get().strip()
    timestamp = login_time_entry.get().strip()
    status = login_status_combo.get().strip().upper()

    if not username or not ip or not timestamp or not status:
        messagebox.showwarning(
            "Input Error",
            "Please fill all login details."
        )
        return

    if not valid_ip(ip):
        messagebox.showerror(
            "Invalid IP",
            "Enter a valid IPv4 address."
        )
        return

    try:
        datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        messagebox.showerror(
            "Invalid Date",
            "Use YYYY-MM-DD HH:MM:SS format."
        )
        return

    if status not in ["SUCCESS", "FAILED"]:
        messagebox.showerror(
            "Invalid Status",
            "Select SUCCESS or FAILED."
        )
        return

    record = {
        "Timestamp": timestamp,
        "Username": username,
        "IP": ip,
        "Status": status
    }

    try:
        # Save login record
        save_login_record(record)

        # Add to login history
        login_history.append(record)

        # Detect security threats
        detect_threats()

        # Update login table
        display_records()

        # Clear input fields
        login_username_entry.delete(0, tk.END)
        login_ip_entry.delete(0, tk.END)

        login_time_entry.delete(0, tk.END)
        login_time_entry.insert(
            0,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        )

        login_status_combo.set("SUCCESS")

        messagebox.showinfo(
            "Success",
            "Login record added successfully!"
        )

    except OSError as e:
        messagebox.showerror("File Error", str(e))

# -------------------------------------------------
# DISPLAY LOGIN RECORDS
# -------------------------------------------------

def display_records():
    for item in tree.get_children():
        tree.delete(item)

    for record in login_history:
        tree.insert(
            "",
            tk.END,
            values=(
                record["Timestamp"],
                record["Username"],
                record["IP"],
                record["Status"]
            )
        )

    status_label.config(
        text=f"Loaded {len(login_history)} login records"
    )


# -------------------------------------------------
# DISPLAY SECURITY EVENTS
# -------------------------------------------------


def show_events():

    event_window = tk.Toplevel(root)
    event_window.title("Security Events")
    event_window.geometry("1100x500")
    event_window.configure(bg="#eaf1f8")

    title = tk.Label(
        event_window,
        text="SECURITY EVENT HISTORY",
        font=("Arial", 16, "bold"),
        bg="#eaf1f8",
        fg="#17365d"
    )
    title.pack(pady=10)

    columns = EVENT_COLUMNS

    event_tree = ttk.Treeview(
        event_window,
        columns=columns,
        show="headings"
    )

    for col in columns:
        event_tree.heading(col, text=col)
        event_tree.column(col, width=200, anchor="center")

    event_tree.pack(
        fill="both",
        expand=True,
        padx=15,
        pady=10
    )

    try:
        with open(
            EVENT_FILE,
            "r",
            newline="",
            encoding="utf-8-sig"
        ) as f:

            reader = csv.DictReader(f)

            # Clean column names
            if reader.fieldnames:
                reader.fieldnames = [
                    name.strip() for name in reader.fieldnames
                ]

            count = 0

            for row in reader:

                # Clean data
                row = {
                    str(key).strip(): (value or "").strip()
                    for key, value in row.items()
                    if key is not None
                }

                values = [
                    row.get("Timestamp", ""),
                    row.get("Username", ""),
                    row.get("IP", ""),
                    row.get("Event", ""),
                    row.get("Severity", "")
                ]

                if any(values):
                    event_tree.insert(
                        "",
                        tk.END,
                        values=values
                    )
                    count += 1

        total_label = tk.Label(
            event_window,
            text=f"Total Security Events: {count}",
            font=("Arial", 12, "bold"),
            bg="#eaf1f8",
            fg="#17365d"
        )
        total_label.pack(pady=8)

        if count == 0:
            messagebox.showwarning(
                "No Events",
                "No event records were found. Check the CSV headers and data."
            )

    except Exception as e:
        messagebox.showerror(
            "Security Event Error",
            str(e)
        )

# -------------------------------------------------
# PANDAS AND NUMPY ANALYSIS
# -------------------------------------------------

def analyze_logs():
    if not login_history:
        messagebox.showwarning(
            "No Data", "Please load a log file or add a login record first."
        )
        return

    df = pd.DataFrame(login_history)

    total = len(df)
    successful = int(np.sum(df["Status"] == "SUCCESS"))
    failed = int(np.sum(df["Status"] == "FAILED"))
    failure_percentage = (failed / total) * 100
    unique_ips = int(df["IP"].nunique())

    top_ip = (
        df[df["Status"] == "FAILED"]["IP"]
        .value_counts()
        .head(1)
    )

    most_failed_ip = top_ip.index[0] if not top_ip.empty else "None"

    result = (
        f"TOTAL LOGIN ATTEMPTS: {total}\n\n"
        f"SUCCESSFUL LOGINS: {successful}\n\n"
        f"FAILED LOGINS: {failed}\n\n"
        f"FAILURE PERCENTAGE: {failure_percentage:.2f}%\n\n"
        f"UNIQUE IP ADDRESSES: {unique_ips}\n\n"
        f"MOST FAILED IP: {most_failed_ip}\n\n"
        f"SECURITY EVENTS: {len(security_events)}"
    )

    messagebox.showinfo("Login Activity Analysis", result)


# -------------------------------------------------
# GENERATE SECURITY REPORT
# -------------------------------------------------

def generate_report():
    if not login_history:
        messagebox.showwarning(
            "No Data", "Load logs or add login records before generating a report."
        )
        return

    try:
        df = pd.DataFrame(login_history)
        summary = df.groupby(
            ["Username", "Status"]
        ).size().unstack(fill_value=0)

        summary.to_csv(REPORT_FILE)

        messagebox.showinfo(
            "Report Generated",
            f"Security report saved at:\n{REPORT_FILE}"
        )

    except (OSError, ValueError) as e:
        messagebox.showerror("Report Error", str(e))


# -------------------------------------------------
# ADD USER ACCOUNT
# -------------------------------------------------

def add_user():
    username = username_entry.get().strip()
    role = role_entry.get().strip()

    if not username or not role:
        messagebox.showwarning(
            "Input Error", "Enter both username and role."
        )
        return

    if username in user_accounts:
        messagebox.showwarning(
            "Duplicate User", "This username already exists."
        )
        return

    try:
        with open(USER_FILE, "a", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow([username, role])

        user_accounts[username] = role

        messagebox.showinfo(
            "Success", "User account added successfully."
        )

        username_entry.delete(0, tk.END)
        role_entry.delete(0, tk.END)

    except OSError as e:
        messagebox.showerror("File Error", str(e))


# -------------------------------------------------
# PUBLIC CYBERSECURITY ALERTS (CISA)
# -------------------------------------------------

def fetch_cyber_alerts():
    url = (
        "https://www.cisa.gov/sites/default/files/"
        "feeds/known_exploited_vulnerabilities.json"
    )

    try:
        request = urllib.request.Request(
            url,
            headers={"User-Agent": "CybersecurityMonitor/1.0"}
        )

        with urllib.request.urlopen(request, timeout=15) as response:
            data = json.loads(response.read().decode("utf-8"))

        vulnerabilities = data.get("vulnerabilities", [])

        window = tk.Toplevel(root)
        window.title("Public Cybersecurity Alerts")
        window.geometry("850x500")

        output = tk.Text(window, font=("Arial", 10), wrap="word")
        output.pack(fill="both", expand=True, padx=10, pady=10)

        output.insert(
            tk.END,
            "CISA KNOWN EXPLOITED VULNERABILITIES\n"
            + "=" * 55 + "\n\n"
        )

        for item in vulnerabilities[-10:]:
            output.insert(
                tk.END,
                f"Name: {item.get('vulnerabilityName', 'N/A')}\n"
                f"CVE: {item.get('cveID', 'N/A')}\n"
                f"Vendor: {item.get('vendorProject', 'N/A')}\n"
                f"Product: {item.get('product', 'N/A')}\n"
                f"Date Added: {item.get('dateAdded', 'N/A')}\n"
                f"Description: {item.get('shortDescription', 'N/A')}\n"
                + "-" * 55 + "\n\n"
            )

        output.config(state="disabled")

    except Exception as e:
        messagebox.showerror(
            "Cybersecurity Alert Error",
            f"Could not retrieve public alerts.\n{e}"
        )


# -------------------------------------------------
# MAIN GUI WINDOW
# -------------------------------------------------

root = tk.Tk()
root.title("Cybersecurity Log Monitoring and Threat Identification System")
root.geometry("1150x820")
root.minsize(950, 700)
root.configure(bg="#eaf1f8")

title = tk.Label(
    root,
    text="CYBERSECURITY LOG MONITORING SYSTEM",
    font=("Arial", 21, "bold"),
    bg="#eaf1f8",
    fg="#17365d"
)
title.pack(pady=(12, 3))

subtitle = tk.Label(
    root,
    text="System Activity Monitoring | Threat Identification",
    font=("Arial", 11),
    bg="#eaf1f8",
    fg="#444444"
)
subtitle.pack(pady=3)

# Main action buttons
button_frame = tk.Frame(root, bg="#eaf1f8")
button_frame.pack(pady=10)

button_style = {
    "font": ("Arial", 9, "bold"),
    "bg": "#245b91",
    "fg": "white",
    "width": 18,
    "height": 2,
    "cursor": "hand2"
}

tk.Button(
    button_frame, text="Load Log File",
    command=process_logs, **button_style
).grid(row=0, column=0, padx=4, pady=4)

tk.Button(
    button_frame, text="Analyze Logs",
    command=analyze_logs, **button_style
).grid(row=0, column=1, padx=4, pady=4)

tk.Button(
    button_frame, text="Security Events",
    command=show_events, **button_style
).grid(row=0, column=2, padx=4, pady=4)

tk.Button(
    button_frame, text="Generate Report",
    command=generate_report, **button_style
).grid(row=0, column=3, padx=4, pady=4)

tk.Button(
    button_frame, text="Public Cyber Alerts",
    command=fetch_cyber_alerts, **button_style
).grid(row=0, column=4, padx=4, pady=4)

# User account management form
user_frame = tk.LabelFrame(
    root,
    text="User Account Management",
    font=("Arial", 11, "bold"),
    bg="#eaf1f8",
    padx=10,
    pady=8
)
user_frame.pack(fill="x", padx=20, pady=7)

tk.Label(user_frame, text="Username:", bg="#eaf1f8").grid(
    row=0, column=0, padx=5, pady=5
)
username_entry = tk.Entry(user_frame, width=20)
username_entry.grid(row=0, column=1, padx=5)

tk.Label(user_frame, text="Role:", bg="#eaf1f8").grid(
    row=0, column=2, padx=5
)
role_entry = tk.Entry(user_frame, width=20)
role_entry.grid(row=0, column=3, padx=5)

tk.Button(
    user_frame,
    text="Add User",
    command=add_user,
    bg="#16834a",
    fg="white",
    font=("Arial", 10, "bold")
).grid(row=0, column=4, padx=10)

# Add login record form
login_frame = tk.LabelFrame(
    root,
    text="Add New Login Record",
    font=("Arial", 11, "bold"),
    bg="#eaf1f8",
    padx=10,
    pady=8
)
login_frame.pack(fill="x", padx=20, pady=7)

tk.Label(login_frame, text="Username:", bg="#eaf1f8").grid(
    row=0, column=0, padx=5, pady=5
)
login_username_entry = tk.Entry(login_frame, width=17)
login_username_entry.grid(row=0, column=1, padx=5)

tk.Label(login_frame, text="IP Address:", bg="#eaf1f8").grid(
    row=0, column=2, padx=5
)
login_ip_entry = tk.Entry(login_frame, width=17)
login_ip_entry.grid(row=0, column=3, padx=5)

tk.Label(login_frame, text="Date & Time:", bg="#eaf1f8").grid(
    row=1, column=0, padx=5, pady=5
)
login_time_entry = tk.Entry(login_frame, width=17)
login_time_entry.grid(row=1, column=1, padx=5)
login_time_entry.insert(
    0, datetime.now().strftime("%Y-%m-%d %H:%M:%S")
)

tk.Label(login_frame, text="Login Status:", bg="#eaf1f8").grid(
    row=1, column=2, padx=5
)
login_status_combo = ttk.Combobox(
    login_frame,
    values=["SUCCESS", "FAILED"],
    state="readonly",
    width=14
)
login_status_combo.grid(row=1, column=3, padx=5)
login_status_combo.set("SUCCESS")

tk.Button(
    login_frame,
    text="ADD LOGIN",
    command=add_login_record,
    bg="#16834a",
    fg="white",
    font=("Arial", 10, "bold"),
    width=16
).grid(row=0, column=4, rowspan=2, padx=12, pady=5)

# Login records table
table_frame = tk.LabelFrame(
    root,
    text="System Login Records",
    font=("Arial", 12, "bold"),
    bg="#eaf1f8",
    padx=10,
    pady=8
)
table_frame.pack(fill="both", expand=True, padx=20, pady=7)

columns = ("Timestamp", "Username", "IP", "Status")
tree = ttk.Treeview(
    table_frame,
    columns=columns,
    show="headings",
    height=10
)

for col in columns:
    tree.heading(col, text=col)
    tree.column(col, width=240, anchor="center")

tree.pack(fill="both", expand=True)

status_label = tk.Label(
    root,
    text="Please load a system log file or add a login record",
    font=("Arial", 10, "bold"),
    bg="#eaf1f8",
    fg="#17365d"
)
status_label.pack(pady=8)

# Start application
initialize_files()
root.mainloop()
