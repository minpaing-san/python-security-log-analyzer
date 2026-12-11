# Python Security Log Analyzer

## Project Overview
A beginner-level cybersecurity project built with Python.
This tool analyzes Linux authentication logs to identify
failed login attempts and detect potentially suspicious IP addresses.

## Features
- Count total log entries
- Count failed login attempts
- Count successful login attempts
- Group failed login attempts by IP address
- Detect suspicious IP addresses using a configurable threshold
- Generate a security analysis report
- Handle missing files and invalid log entries

## Requirements
- Python 3
- Linux / Kali Linux

## How to Run

1. Clone or download this repository.
2. Open the project directory.
3. Run the program:

python3 main.py
## Configuration

The default detection threshold is 5 failed login attempts.

You can change the value of THRESHOLD in main.py.

## Project Structure

01-log-analyzer/
├── main.py
├── security.log
├── report.txt
├── README.md
└── .gitignore
## Sample Data Disclaimer

The included security.log contains synthetic test data.
The IP addresses are reserved documentation addresses
and do not represent real attackers.

## Limitations

This tool uses simple text matching and a fixed threshold.
An alert indicates potentially suspicious activity,
not confirmed malicious behavior.

## Learning Objectives

- Python file handling
- String processing
- Dictionaries
- Log analysis
- Error handling
- Basic SOC Analyst concepts

## Author
Cybersecurity Learning Portfolio
