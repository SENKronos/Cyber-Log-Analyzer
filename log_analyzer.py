import re
import csv
from collections import Counter
import matplotlib.pyplot as plt


LOG_PATTERN = r'(?P<ip>\d+\.\d+\.\d+\.\d+) - - \[(?P<date>.*?)\] "(?P<method>\w+) (?P<path>.*?) .*?" (?P<status>\d+) (?P<size>\d+)'

def run_analysis():
    data = []
    
    with open('access.log', 'r') as f:
        for line in f:
            match = re.search(LOG_PATTERN, line)
            if match:
                data.append(match.groupdict())

    
    
    failed_attempts = [entry['ip'] for entry in data if entry['status'] == '401']
    bf_counts = Counter(failed_attempts)
    
    print("--- CYBER LOG ANALYSIS REPORT ---")
    for ip, count in bf_counts.items():
        if count >= 3:
            print(f"[!] ALERT: Brute Force detected from {ip} ({count} failed attempts)")

    # SAVE TO CSV
    keys = data[0].keys()
    with open('output_logs.csv', 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=keys)
        writer.writeheader()
        writer.writerows(data)
    print("[+] Results saved to output_logs.csv")

    
    all_ips = [entry['ip'] for entry in data]
    ip_counts = Counter(all_ips).most_common(5)
    names, counts = zip(*ip_counts)

    plt.bar(names, counts, color='red')
    plt.title('Requests per IP (Top 5)')
    plt.xlabel('IP Address')
    plt.ylabel('Count')
    plt.savefig('visual_report.png') # Saves the graph
    print("[+] Graph saved as visual_report.png")
    plt.show()

if __name__ == "__main__":
    run_analysis()