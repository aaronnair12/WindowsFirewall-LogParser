# 🛡️🔍 **Windows Firewall Log Parser** 🛡️🔍 
A GUI-based Python tool to parse and analyze Windows Firewall logs. This project allows users to efficiently parse firewall logs and analyze useful information, such as IP addresses, ports, allowed/dropped connections, protocols, etc. It provides a graphical interface to make log parsing easy and accessible for everyone, even those who are non-technical.

## ⭐ **Features** 
- **GUI Interface:** A user-friendly interface built with [CustomTkinter](https://customtkinter.tomschimansky.com/) for easy interaction.
- **Integrity:** Automatic log hashing to verify file integrity.
- **Log Parsing:** Ability to read and parse Windows Firewall logs (ex. pfirewall.log).
- **Filtering:** Filter logs based off criteria (ex. Source/Destination IP address, Source/Destination Port, Action, etc).
- **Statistics:** Statistics tab showing the most common source/destination IP addresses and ports, protocols, and more. 
- **Visuals:** Bar graph and Pie chart of the users selected statistic, available to be downloaded and saved. 
- **Cross-Platform:** Script can be executed on any operating system, only requires a Windows Firewall log to be provided.

## 🧠 **Parsing Logic**

The tool utilizes the use of regular expressions to discover log entries in the log that match the user's desired filter(s). 

~~~
#Windows Firewall Log Entry Example
2025-09-06 13:41:30 DROP UDP 192.168.86.24 224.0.0.251 5353 5353 333 - - - - - - - RECEIVE

#Windows Firewall Log Entry Pattern
(DATE) (TIME) (ACTION) (PROTOCOL) (SRC-IP) (DST-IP) (SRC-PORT) (DST-PORT) (SIZE) (TCP-FLAGS) (TCP-SYN) (TCP-ACK) (TCP-WIN) (ICMP-TYPE) (ICMP-CODE) (INFO) (PATH)

#Python Corresponding Regular Expression Default Pattern
rb'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} (?:\w+-\w+-\w+|ALLOW|DROP) (?:\w+|-) \S+ \S+ (?:\d{1,5}|-) (?:\d{1,5}|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:SEND|RECEIVE|-)
~~~

When the user first inputs a log file, the whole log will be displayed in the log box. If the user inputs data to parse, the regular expression will reflect the entry. 

For example, the user wants to parse for all allowed log entries with a destination port of 53 (DNS). The action will be "ALLOW" with the destination port being "53":

~~~
#Updated Python Regular Expression 
rb'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} ("ALLOW") (?:\w+|-) \S+ \S+ (?:\d{1,5}|-) ("53") (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:SEND|RECEIVE|-)

#Example of a Log Entry That Matches The Regular Expression
2025-09-05 22:23:30 ALLOW UDP 192.168.86.28 192.168.86.1 60134 53 0 - - - - - - - SEND
~~~

All entries in the log that match the regular expression fill will be displayed. Whenever the use adds/removes a filter and parses the log, the regular expression will update. 

## 🔗 **Dependencies**

### 🖥️ Python 3.10 or newer and pip

#### Windows Python Install (Easier to install from Python [site](https://www.python.org/downloads/)):
~~~
#Install Python using winget (Windows Packet Manager)
winget install Python.Python.3

#Verify Python installation 
python --version

#Verify pip installation
pip --version
~~~

#### macOS Python Install:
~~~
#Python install 
brew install python

#Verify installation
python3 --version

#Verify pip installation
pip3 --version
~~~

#### Ubuntu/Debian/Kali Linux Python Install:
~~~
#Update package lists
sudo apt update

#Install Python 3 and pip
sudo apt install python3 python3-pip

#Verify Python and pip installation 
python3 --version
pip3 --version
~~~

#### Fedora/Red Hat/CentOS Linux Python Install:
~~~
#Install Python 3 and pip
sudo dnf install python3 python3-pip

#Verify Python and pip installation
python3 --version
pip3 --version
~~~ 

### 📦 Built-In Python Libraries:
- [_re_](https://docs.python.org/3/library/re.html) : Regular Expressions - For searching/indexing log.
- [_textwrap_](https://docs.python.org/3/library/textwrap.html) : Textwrap - For text formatting.
- [_hashlib_](https://docs.python.org/3/library/hashlib.html) : Hashing - For integrity check of log file.
- [_datetime_](https://docs.python.org/3/library/datetime.html) : Datetime - For verifying date filter entry.
- [_sys_](https://docs.python.org/3/library/sys.html) : System - For the use of sys.exit().
- [_ipaddress_](https://docs.python.org/3/library/ipaddress.html) : IP Address - For verifying IP filter entries.
- [_time_](https://docs.python.org/3/library/time.html) : Time - For time information. 
- [_logging_](https://docs.python.org/3/library/logging.html) : Logging - For logging information.
- [_os_](https://docs.python.org/3/library/os.html) : Operating System - For the use of OS commands.
- [_tkinter_](https://docs.python.org/3/library/tkinter.html) : Tkinter - For the use of 'filedialog' file selection window. 
- [_webbrower_](https://docs.python.org/3/library/webbrowser.html) : Web Brower - For opening a link in a web browser. 

### 🔌 Required Third-Party Python Libraries:
- [_customtkinter_](https://pypi.org/project/customtkinter/) : CustomTkinter - For creating the GUI.
- [_CTkMessagebox_](https://pypi.org/project/CTkMessagebox/) : CTkMessagebox - For creating error windows.
- [_matplotlib.pyplot_](https://pypi.org/project/matplotlib/) : Matplotlib - For creating visuals/graphs/charts.

### 🛠️ Installing Third-Party Python Libraries:

#### Windows Install:
~~~
pip install customtkinter CTkMessagebox matplotlib
~~~

#### macOS/Linux Install:
~~~
pip3 install customtkinter CTkMessagebox matplotlib
~~~

#### OR (Linux - If previous command fails):
~~~
python3 -m pip install customtkinter CTkMessagebox matplotlib
~~~

## 🔧 **Setup Instructions**

### (Option 1️⃣) - Download as a ZIP:

1. Click the green ***Code*** button at the top of the repository

    ![Green Code Button](README_Images/CodeButton.png)

2. Select ***Download ZIP***

    ![Download ZIP Button](README_Images/DownloadZIPButton.png)

### (Option 2️⃣) - Clone the Repository (Requires Git):

1. Execute the following command in your terminal
~~~
git clone https://github.com/aaronnair12/WindowsFirewall-LogParser.git
~~~

## 📘 **Tutorial**

#### 1. Verify that all [Dependencies](#🔗-dependencies) are met

#### 2. Run `WindowsFirewall_LogParser.py`

#### 3. Select either `Parse Local Windows Firewall Log` or `Provide Windows Firewall Log`

![Parse Button Options](README_Images/ParseButtons.png)

- **Parse Local Windows Firewall Log:** Will attempt to go and collect the local firewall log (C:\Windows\System32\LogFiles\Firewall\pfirewall.log).

- **Provide Windows Firewall Log:** Allows the user to provide a Windows Firewall log file.

The log file will be displayed in the log textbox. 

#### 4. Implement desired filters/indexes 

![Filter/Indexing Options](README_Images/FilterOptions.png)

- After entering desired indexes, press "Enter" or click the `Parse` button. 

- The log textbox will update to meet the requested index.

#### 5. (Optional) Select the `Statistics` drop down menu to view available statistics and visuals.

## 📝 **Logging File**

The tool generates a log file (`WindowsFirewall_LogParser.log`) in the same directory the script resides. 

## 📜 **License**
This project is licensed under the MIT - see the [License](LICENSE) file for details. 

