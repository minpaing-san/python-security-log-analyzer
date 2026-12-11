# Python Security Log Analyzer
# Project 01 - SOC Analyst Portfolio

total_logs = 0
failed_logins = 0
successful_logins = 0

failed_ips = {}

THRESHOLD = 5

try:

    # Read security log file
    with open("security.log", "r") as file:

        for line in file:

            # Skip empty lines
            if not line.strip():
                continue

            total_logs += 1

            if "Failed password" in line:

                parts = line.split()

                # Validate log structure
                if "from" not in parts:
                    print("[WARNING] Invalid log format skipped")
                    total_logs -= 1
                    continue

                ip = parts[parts.index("from") + 1]

                failed_logins += 1

                failed_ips[ip] = failed_ips.get(ip, 0) + 1

            elif "Accepted password" in line:

                successful_logins += 1

    # Create report
    report = []

    report.append("===== SECURITY LOG ANALYSIS REPORT =====")
    report.append(f"Total Logs: {total_logs}")
    report.append(f"Failed Login Attempts: {failed_logins}")
    report.append(f"Successful Login Attempts: {successful_logins}")

    report.append("")
    report.append("===== FAILED LOGIN BY IP =====")

    for ip, count in failed_ips.items():
        report.append(f"{ip}: {count} attempts")

    report.append("")
    report.append("===== SUSPICIOUS IP DETECTION =====")

    suspicious_found = False

    for ip, count in failed_ips.items():

        if count >= THRESHOLD:
            report.append(f"[ALERT] {ip} - {count} failed attempts")
            suspicious_found = True

    if not suspicious_found:
        report.append("No suspicious IP detected.")

    report.append("")
    report.append("Note: Alerts indicate suspicious activity,")
    report.append("not confirmed malicious activity.")

    report.append("========================================")

    # Display report
    for line in report:
        print(line)

    # Save report
    with open("report.txt", "w") as file:
        file.write("\n".join(report) + "\n")

    print("\nReport saved successfully: report.txt")

except FileNotFoundError:
    print("[ERROR] security.log file not found.")

except PermissionError:
    print("[ERROR] Permission denied. Cannot access the file.")

except OSError as error:
    print(f"[ERROR] File operation failed: {error}")
