r'''

-----------------------------------------------------------------------------------------------------
|         __        ___           _                     _____ _                        _ _          |
|         \ \      / (_)_ __   __| | _____      _____  |  ___(_)_ __ _____      ____ _| | |         |
|          \ \ /\ / /| | '_ \ / _` |/ _ \ \ /\ / / __| | |_  | | '__/ _ \ \ /\ / / _` | | |         |
|           \ V  V / | | | | | (_| | (_) \ V  V /\__ \ |  _| | | | |  __/\ V  V / (_| | | |         |
|            \_/\_/  |_|_| |_|\__,_|\___/ \_/\_/ |___/ |_|   |_|_|  \___| \_/\_/ \__,_|_|_|         |
|                             _                  ____                                               |        
|                            | |    ___   __ _  |  _ \ __ _ _ __ ___  ___ _ __                      |          
|                            | |   / _ \ / _` | | |_) / _` | '__/ __|/ _ \ '__|                     |          
|                            | |__| (_) | (_| | |  __/ (_| | |  \__ \  __/ |                        |          
|                            |_____\___/ \__, | |_|   \__,_|_|  |___/\___|_|                        |          
|                                        |___/                                                      |          
|                                                                                                   |
|                              Author: https://github.com/aaronnair12                               |    
|                                                                                                   |
------------------------------------------------------------------------------------------------------

'''


'''Importing Built-In Libraries'''

#Regular Expressions - For searching/indexing log
import re 

#Textwrap - For text format/wrapping in error windows
import textwrap 

#Hashing - For integrity check of log file
import hashlib 

#Datetime - For verifying date filter entry
from datetime import datetime 

#System - For using sys.exit()
import sys 

#IP Address - For verifying IP filter entry
import ipaddress 

#Time - For the time label on main window
import time 

#Logging - For logging - output in log file
import logging 

#Operating System - For using OS commands (checking/removing log file, installing third-party libraries)
import os 

#File Dialog - For file selection window (user selecting log file)
from tkinter import filedialog

#Web Browser - For opening GitHub when clicking help button
import webbrowser

'''Begin Logging \\ Importing Third-Party Libraries'''

#Checks if this scripts log file is already present in the current directory - Following code executes if one is present
if os.path.isfile('WindowsFirewall_LogParser.log'):

        #Removes the log file - allows for the new one to be created and accept logs when script is executed
        os.remove('WindowsFirewall_LogParser.log')

#Configure logging here to allow log entries during the importing of third-party libraries
logging.basicConfig(filename= 'WindowsFirewall_LogParser.log', level=logging.DEBUG, format='%(name)s-%(process)d-%(levelname)s-%(asctime)s %(message)s')

#Matplotlib uses Pillow which is forked off PIL, PIL autogenerates logs when the script if executed. This prevents the logs from being sent to log file
logging.getLogger("PIL").setLevel(logging.CRITICAL)

#Prevents matplotlib from autogenerating logs when script execution begins
logging.getLogger("matplotlib").setLevel(logging.CRITICAL) 

try:

    logging.info(f'Importing third-party libraries')

    '''Importing Third-Party libraries - if libraries installed, no error will occur - if libraries not installed, ImportError will occur'''

    #customtkinter Third-Party - For creating GUI
    import customtkinter 

    #CTkMessageBox Third-Party - For creating error windows
    from CTkMessagebox import CTkMessagebox 

    #matplotlib Third-Party - For creating visuals/graphs/charts
    import matplotlib.pyplot as plt 

    logging.info(f'All third-party libraries are installed')

except ImportError as e:

    try:

        '''
        
        Occurs if the user is missing any required third-party libraries

        Results in the script exiting - User needs to install necessary libraries

        '''

        logging.error(f'Missing third-party libraries')

        print(f'\nOne or More Required Third-Party Libraries Are Missing\n')

        print(f'Required Third-party Libraries: customtkinter, CTkMessagebox, matplotlib')
        print(f'Please make sure you\'re using the most current version of Python.\n')

        print(f'Please download the necessary third-party libraries and run the script again.\n')

        print(f'For assistance, please read the README.md in the GitHub.')

        logging.info(f'Exiting Script - User Required to Install Necessary Libraries')

        sys.exit()

    except Exception as e:

        logging.error(f'Error - {e}')

        print(f'{e}')



class LogPars(customtkinter.CTk):

    def __init__(self):

        try:

            '''

            LogPars is the primary class that contains:

                - The creation of the main window 
                
                    - the dimensions of the window is configured using the 'self.GetWindowSize' function

                    - the window title is configured

                    - configuring columns and rows - as .grid is used to place object's/widget's
                
                
                - The creation and placing of all the object's/widget's on the main window

                    - buttons, textboxes, frames, option menu, entries

                    - majority of these execute a function (command variable) when interacted with

                    
                - Functions that are executed when the user interacts with the main window

                    - collect/receive firewall log

                    - collect and implement any user filters

                    - parsing 

                    - help/about window 

                    - time update

                    - confirm user wants to exit

            '''

            super().__init__()

            logging.info(f'Creating Main Window')

            #Set window dimensions
            self.geometry(self.GetWindowSize())

            #Set window title
            self.title('Windows Firewall Log Parser')

            #Configure columns on main window
            self.grid_columnconfigure(0, weight=1, minsize=0) #Window Title Frame - Local Windows Firewall Log Button - Date Entry - Log Box
            self.grid_columnconfigure(1, weight=1, minsize=0) #Window Title Frame - Local Windows Firewall Log Button - Action Entry - Log Box
            self.grid_columnconfigure(2, weight=1, minsize=0) #Window Title Frame - Other Firewall Log Button - Protocol Entry - Log Box
            self.grid_columnconfigure(3, weight=1, minsize=0) #Window Title Frame - Other Firewall Log Button - SrcIP Entry - Log Box
            self.grid_columnconfigure(4, weight=1, minsize=0) #Option Menu - Hash Box - DstIP Entry - Log Box
            self.grid_columnconfigure(5, weight=1, minsize=0) #Option Menu - Hash Box - SrcPort Entry - Log Box
            self.grid_columnconfigure(6, weight=1, minsize=0) #About/Help Button - Hash Box - DstPort Entry - Log Box
            self.grid_columnconfigure(7, weight=1, minsize=0) #About/Help Button - Hash Box - Path Entry - Log Box

            #Configure rows on main window
            self.grid_rowconfigure(0, weight=1, minsize=30) #Window Title Frame - Option Menu - Help/About Buttons
            self.grid_rowconfigure(1, weight=1, minsize=30) #Window Title Frame - Hash Box
            self.grid_rowconfigure(2, weight=1, minsize=30) #Provide File Buttons - Hash Box
            self.grid_rowconfigure(3, weight=1, minsize=30) #Parse Options
            self.grid_rowconfigure(4, weight=1, minsize=30) #Parse Button
            self.grid_rowconfigure(5, weight=1, minsize=50) #LogBox
            self.grid_rowconfigure(6, weight=1, minsize=50) #LogBox
            self.grid_rowconfigure(7, weight=1, minsize=50) #LogBox
            self.grid_rowconfigure(8, weight=1, minsize=50) #LogBox
            self.grid_rowconfigure(9, weight=1, minsize=50) #LogBox
            self.grid_rowconfigure(10, weight=1, minsize=50) #LogBox
            self.grid_rowconfigure(11, weight=1, minsize=50) #LogBox
            self.grid_rowconfigure(12, weight=1, minsize=50) #LogBox
            self.grid_rowconfigure(13, weight=1, minsize=50) #LogBox

            #Create frame that holds the main title and time
            self.WindowTitleFrame = customtkinter.CTkFrame(self, corner_radius=20)

            #Configure column for 'self.WindowTitleFrame'
            self.WindowTitleFrame.grid_columnconfigure(0, weight=1)

            #Configure column for 'self.WindowTitleFrame'
            self.WindowTitleFrame.grid_rowconfigure(0, weight=1)
            self.WindowTitleFrame.grid_rowconfigure(1, weight=1)

            #Place 'self.WindowTitleFrame' in the main window
            self.WindowTitleFrame.grid(row=0, rowspan=2, column=0, columnspan=4, sticky='nesw', pady=(25,0), padx=(15,0))

            #Create and place the window title text inside 'self.WindowTitleFrame'
            self.WindowTitle = customtkinter.CTkLabel(self.WindowTitleFrame, text='Windows Firewall Log Parser', font=('Roboto', int(self.WindowTitleFrame.winfo_screenwidth()) / 35)).grid(row=0, column=0, sticky='nesw', pady=(15,0))

            #Create and place the time text inside 'self.WindowTitleFrame'
            self.TimeTitle = customtkinter.CTkLabel(self.WindowTitleFrame, font=('Roboto', 12)) 
            self.TimeTitle.grid(row=3, column=0, padx=25, sticky='nesw')

            #Running function to constantly update 'self.TimeTitle' text
            self.UpdateTime()

            #List of options for the option menu
            options = ['Action', 'Protocol', 'Source IP', 'Destination IP', 'Source Port', 'Destination Port']

            #Creates statistics option menu - function 'self.CreateStatisticWindow' is executed when an option is selected from the option menu
            self.optionmenu = customtkinter.CTkOptionMenu(master=self, values=options, anchor='center', height=35, font=('Roboto', 14), dropdown_font=('Roboto', 14), command=self.CreateStatisticWindow)

            #Set the option menu to 'Statistics'
            self.optionmenu.set('Statistics')

            #Place 'self.optionmenu' in the main window
            self.optionmenu.grid(row=0, column=4, columnspan=2, pady=(25,10), padx=25, sticky='we')

            #Create and place Help/About button - function 'self.CreateAboutHelpWindow' is executed when button is pressed
            self.HelpAboutButton = customtkinter.CTkButton(master=self, text='About and Help', font=('Roboto', 14), corner_radius=10, height=35, command=self.CreateAboutHelpWindow)
            self.HelpAboutButton.grid(row=0, column=6, columnspan=2, pady=(25,10), padx=(0, 25), sticky='we')

            #Used when multiple windows are created/used - 'None' indicates there are no other windows open besides the main window - Used in 'self.CreateStatisticWindow' function
            self.toplevel_window = None

            #Create and place the log box - textbox that holds the log data - state is set to 'disabled' to prevent the user from being able to make edits
            self.LogBox = customtkinter.CTkTextbox(master=self, corner_radius=20, font=('Arial', 21))
            self.LogBox.configure(state='disabled')
            self.LogBox.grid(row=5, column=0, sticky='nswe', columnspan=8, rowspan=9, pady=15, padx=25)

            #Create and place the 'Parse Local Windows Firewall Log' button - function 'self.GetWindowsFirewallLog' is executed when button is pressed
            self.ProvideWindowsFLogFile = customtkinter.CTkButton(master=self, text='Parse Local Windows Firewall Log', command=self.GetWindowsFirewallLog, corner_radius=10)
            self.ProvideWindowsFLogFile.configure(height=50, font=('Roboto', 16))
            self.ProvideWindowsFLogFile.grid(row=2, column=0, pady=(20,0), padx=(15,0) , sticky='wes', columnspan=2)

            #Create and place the 'Provide Windows Firewall Log' button - function 'self.ProvideWindowsFirewallLog' is executed when button is pressed
            self.ProvideOtherLogFile = customtkinter.CTkButton(master=self, text='Provide Windows Firewall Log', command=self.ProvideWindowsFirewallLog, corner_radius=10)
            self.ProvideOtherLogFile.configure(height=50, font=('Roboto', 16))
            self.ProvideOtherLogFile.grid(row=2, column=2, pady=(20,0), padx=(15,0), sticky='wes', columnspan=2)

            #Create and place the hash box - textbox that holds log path and MD5/SHA256 hashes - state is set to 'disabled' to prevent the user from being able to make edits
            self.HashBox = customtkinter.CTkTextbox(master=self, corner_radius=20, font=('Arial', 12), activate_scrollbars=False)
            self.HashBox.configure(state='disabled', height=125)
            self.HashBox.grid(row=1, column=4, sticky='wes', columnspan=4, rowspan=2, padx=15)

            #Global variable to hold the path of the log file being analyzed - variable holds nothing to start 
            self.LogPath = ''

            #Create and place the date entry box
            self.Date = customtkinter.CTkEntry(master=self, placeholder_text='Date: yyyy-mm-dd')
            self.Date.grid(row=3, column=0, sticky='we', padx=15, pady=(20,0))

            #Create and place the action entry box
            self.Action = customtkinter.CTkEntry(master=self, placeholder_text='Action (ALLOW|DROP)')
            self.Action.grid(row=3, column=1, sticky='we', padx=15, pady=(20,0))


            self.Protocol = customtkinter.CTkEntry(master=self, placeholder_text='Protocol')
            self.Protocol.grid(row=3, column=2, stick='we', padx=15, pady=(20,0))

            #Create and place the srcip entry box
            self.SrcIP = customtkinter.CTkEntry(master=self, placeholder_text='Source IP')
            self.SrcIP.grid(row=3, column=3, sticky='we', padx=15, pady=(20,0))

            #Create and place the dstip entry box
            self.DstIP = customtkinter.CTkEntry(master=self, placeholder_text='Destination IP')
            self.DstIP.grid(row=3, column=4,  sticky='we', padx=15, pady=(20,0))

            #Create and place the srcport entry box
            self.SrcPort = customtkinter.CTkEntry(master=self, placeholder_text='Source Port')
            self.SrcPort.grid(row=3, column=5, sticky='we', padx=15, pady=(20,0))

            #Create and place the dstport entry box
            self.DstPort = customtkinter.CTkEntry(master=self, placeholder_text='Destination Port')
            self.DstPort.grid(row=3, column=6,  sticky='we', padx=15, pady=(20,0))

            #Create and place the path entry box
            self.Path = customtkinter.CTkEntry(master=self, placeholder_text='Path (SEND|RECEIVE)')
            self.Path.grid(row=3, column=7,  sticky='we', padx=15, pady=(20,0))

            #Create and place the parse button - function 'self.Parse' is executed when pressed
            self.ParseButton = customtkinter.CTkButton(master=self, text='Parse', command=self.Parse, corner_radius=10)
            self.ParseButton.configure(font=('Roboto', 14))
            self.ParseButton.grid(row=4, column=3, columnspan=2, pady=(20,0), sticky='wens')

            logging.info(f'Main Window Created')


            #If user attempts to close main window
            #self.ConfirmClose is a pop-up window to confirm the user wants to close the main window
            self.protocol('WM_DELETE_WINDOW', self.ConfirmClose)

            #Allows User to press "ENTER" after typing filter to automatically parse
            #Required to create "event=None" parameter for 'self.Parse' function as an event object automatically is passed as an argument
            self.Date.bind('<Return>', self.Parse)
            self.Protocol.bind('<Return>', self.Parse)
            self.Action.bind('<Return>', self.Parse)
            self.SrcIP.bind('<Return>', self.Parse)
            self.DstIP.bind('<Return>', self.Parse)
            self.SrcPort.bind('<Return>', self.Parse)
            self.DstPort.bind('<Return>', self.Parse)
            self.Path.bind('<Return>', self.Parse)

        #If any errors occured when creating the main window
        except Exception as e:

            print(f'{e}')
            logging.error(f'Error Creating Main Window: {e}')
            sys.exit()


    def ProvideWindowsFirewallLog(self):

        try:

            '''
            
            ProvideWindowsFirewallLog (self.ProvideWindowsFirewallLog) function executes when 'Provide Windows Firewall Log' button is pressed


            It begins by requesting the Windows Firewall Log from the user and storing the path under the variable 'self.OtherLogFile' using
            'filedialog.askopenfilename()'

            Using the path, the file is opened three times to perform a few tasks:

                1. Reads the second line of the log to confirm the log is a Windows Firewall Log (confirms the second line is '#Software: Microsoft Windows Firewall')

                2. Reads the full file in binary to generate the file MD5 and SHA256 Hashes \\ Inserts the file path and hashes to the hash box

                3. Read the file line by line and prints each line into the log box
            
            
            '''

            logging.info(f'Requesting Log File Input From User - self.ProvideWindowsFirewallLog')

            #Pop-up windows requesting the log file - path of the file is stored under this variable 'self.OtherLogFile'
            self.OtherLogFile = filedialog.askopenfilename(initialdir='~', title='Select Log File')

            #If a log file is provided
            if self.OtherLogFile: 

                logging.info(f'Log File Provided')

                #First time opening the log file
                with open(self.OtherLogFile, 'rb') as f:

                    #Skips over the first line of the log file
                    f.readline()

                    #Reads the second line and stores it under this variable 'secondLine'
                    secondLine = f.readline()

                logging.info(f'Confirming File is a Windows Firewall Log')

                #Confirming the log file is a Windows Firewall Log - by checking if the second line equals '#Software: Microsoft Windows Firewall'
                if secondLine.strip() == b'#Software: Microsoft Windows Firewall': 

                    logging.info(f'Log is Windows Firewall Log')

                    #Make the global variable 'self.LogPath' equal the log path
                    self.LogPath = self.OtherLogFile

                    logging.info(f'Reading Full Log File - Allows for Hashing')

                    #Second time opening the log file 
                    with open(self.OtherLogFile, 'rb') as f:

                        #Reads the full log file - stores it under the variable 'content'
                        content = f.read()

                    logging.info(f'Printing File Path and Hashes') 

                    #Configuring the hash box to allow inserting text - inserting the path of the log file
                    self.HashBox.configure(state='normal')
                    self.HashBox.delete('0.0', 'end')
                    self.HashBox.insert('end', f'File: {self.OtherLogFile}\n')
                    self.HashBox.insert('end', '\n')

                    #Generating the variables to store hashes 
                    self.OtherLogMD5 = hashlib.new('md5')
                    self.OtherLogSHA256 = hashlib.new('sha256')

                    #Update the variables with the 'content' variable to generate the hashes
                    self.OtherLogMD5.update(content)
                    self.OtherLogSHA256.update(content)

                    #Inserting the hashes to the hash box - Configure the hash box to not allow inserting text
                    self.HashBox.insert('end', f'MD5: {self.OtherLogMD5.hexdigest()}\n')
                    self.HashBox.insert('end', '\n')
                    self.HashBox.insert('end', f'SHA256: {self.OtherLogSHA256.hexdigest()}')
                    self.HashBox.configure(state='disabled')

                    #Configuring the log box to allow inserting text
                    self.LogBox.configure(state='normal')
                    self.LogBox.delete('0.0', 'end')

                    logging.info(f'Reading Log File (Line By Line) - Allows for Printing Into Log Box')

                    #Third time opening the log file - reads the log line by line
                    with open(self.OtherLogFile, 'rb') as f:

                        #For each line in the file
                        for line_bytes in f.readlines():
                            
                            #Inserts the line into the log box and inserts an empty line after
                            self.LogBox.insert('end', line_bytes.decode("ascii"))
                            self.LogBox.insert('end', '\n')

                    #Configuring the log box to not allow inserting text
                    self.LogBox.configure(state='disabled')

                    logging.info(f'All Logs Printed Into Log Box')

                else:

                    #If the second line of the provided log file doesn't contain '#Software: Microsoft Windows Firewall' - Meaning the file isn't a Windows Firewall Log (unless edited)

                    logging.error(f'Detection of invalid log - Reason: Second line of log doesn\'t follow pattern (#Software: Microsoft Windows Firewall)')

                    InvalidLogMsg = 'Not a windows firewall log.\n\nReason: Second line of log doesn\'t follow pattern (#Software: Microsoft Windows Firewall)'

                    CTkMessagebox(title='Invalid Log File', 
                          message=textwrap.dedent(InvalidLogMsg),
                          icon='cancel'
                          )
                    
            else:

                #If the user exits the 'filedialog.askopenfilename()' without providing a log file - Only a log entry is created - No other action occurs

                logging.info(f'User Exited the Log Request Window Without Providing a Log File')


        #If any errors occur during execution of the 'ProvidedWindowsFirewallLog' function
        except Exception as e:
                
                logging.error(f'Error - self.ProvideWindowsFirewallLog - {e}')
                print(f'{e}')

    def GetWindowsFirewallLog(self):

        try:

            '''
            
            GetWindowsFirewallLog (self.GetWindowsFirewallLog) function executes when 'Parse Local Windows Firewall Log' button is pressed 

            Instead of having the user input a log file, this will attempt to go collect the Windows Firewall Log on the local machine

                - Path of log file: C:\\Windows\\System32\\LogFiles\\Firewall\\pfirewall.log
            
            Using the path, the file is opened three times to perform a few tasks:

                1. Reads the second line of the log to confirm the log is a Windows Firewall Log (confirms the second line is '#Software: Microsoft Windows Firewall')

                2. Reads the full file in binary to generate the file MD5 and SHA256 Hashes \\ Inserts the file path and hashes to the hash box

                3. Read the file line by line and prints each line into the log box
            
            '''

            logging.info(f'Retriving Local Windows Firewall Log - self.GetWindowsFirewallLog')

            #Variable storing the path of where the local Windows Firewall log is stored
            self.LogWindowsFirewallFile = r"C:\Windows\System32\LogFiles\Firewall\pfirewall.log"

            #If log file is present and accessible
            if self.LogWindowsFirewallFile:

                logging.info(f'Retrieved Local Windows Firewall Log')

                #First time opening the log file
                with open(self.LogWindowsFirewallFile, 'rb') as f:

                    #Skips over the first line of the log file
                    f.readline()

                    #Reads the second line and stores it under this variable 'secondLine'
                    secondLine = f.readline()

                logging.info(f'Confirming File is a Windows Firewall Log')

                #Confirming the log file is a Windows Firewall Log - by checking if the second line equals '#Software: Microsoft Windows Firewall'
                if secondLine.strip() == b'#Software: Microsoft Windows Firewall': 

                    logging.info(f'Log is Windows Firewall Log')

                    #Make the global variable 'self.LogPath' equal the log path
                    self.LogPath = self.LogWindowsFirewallFile

                    logging.info(f'Reading Full Log File - Allows for Hashing')

                    #Second time opening the log file
                    with open(self.LogWindowsFirewallFile, 'rb') as f:

                        #Reads the full log file - stores it under the variable 'content'
                        content = f.read()

                    logging.info(f'Printing File Path and Hashes') 

                    #Configuring the hash box to allow inserting text - inserting the path of the log file
                    self.HashBox.configure(state='normal')
                    self.HashBox.delete('0.0', 'end')
                    self.HashBox.insert('end', f'File {self.LogWindowsFirewallFile}\n')
                    self.HashBox.insert('end', '\n')

                    #Generating the variables to store hashes
                    self.LocalLogMD5 = hashlib.new('md5')
                    self.LocalLogSHA256 = hashlib.new('sha256')

                    #Update the variables with the 'content' variable to generate the hashes
                    self.LocalLogMD5.update(content)
                    self.LocalLogSHA256.update(content)

                    #Inserting the hashes to the hash box - Configure the hash box to not allow inserting text
                    self.HashBox.insert('end', f'MD5: {self.LocalLogMD5}\n')
                    self.HashBox.insert('end', '\n')
                    self.HashBox.insert('end', f'SHA256: {self.LocalLogSHA256}')
                    self.HashBox.configure(state='disabled')

                    #Configuring the log box to allow inserting text
                    self.LogBox.configure(state='normal')
                    self.LogBox.delete('0.0', 'end')

                    logging.info(f'Reading Log File (Line By Line) - Allows for Printing Into Log Box')

                    #Third time opening the log file - reads the log line by line
                    with open(self.LogWindowsFirewallFile, 'rb') as f:

                        #For each line in the file
                        for line_bytes in f:

                            #Inserts the line into the log box and inserts an empty line after
                            self.LogBox.insert('end', line_bytes.decode("ascii"))
                            self.LogBox.insert('end', '\n')

                    #Configuring the log box to not allow inserting text
                    self.LogBox.configure(state='disabled')

                    logging.info(f'All Logs Printed Into Log Box')

                else:

                    #If the second line of the provided log file doesn't contain '#Software: Microsoft Windows Firewall' - Meaning the file isn't a Windows Firewall Log (unless edited)

                    logging.error(f'Detection of invalid log - Reason: Second line of log doesn\'t follow pattern (#Software: Microsoft Windows Firewall)')

                    InvalidLogMsg = 'Not a windows firewall log.\n\nReason: Second line of log doesn\'t follow pattern (#Software: Microsoft Windows Firewall)'

                    CTkMessagebox(title='Invalid Log File', 
                          message=textwrap.dedent(InvalidLogMsg),
                          icon='cancel'
                          )


            '''Excepts to handle if an error occurs when attempting to locate/access local Windows Firewall log'''

        #If the user doesn't have proper permissions to access the log file
        except PermissionError as e:

            logging.error(f'Error - self.GetWindowsFirewallLog - {e}')

            PEmessage='Administrative permissions are required to read this file.\n\nInstead, please select the "Provide Windows Firewall Log" button and provide a copy of your local Windows Firewall Log.'

            CTkMessagebox(title='Permission Error', 
                          message=textwrap.dedent(PEmessage),
                          icon='cancel'
                          )

        #If no Windows Firewall log is present on the local machine/in the expected location
        except FileNotFoundError as e:

            logging.error(f'Error - self.GetWindowsFirewallLog - {e}')

            FNFMessage = 'Couldn\'t Locate Windows Firewall Log.\n\n'

            CTkMessagebox(title='Log File Not Found',
                          message=FNFMessage,
                          icon='cancel')

        #Handle any other errors
        except Exception as e:

            logging.error(f'Error - self.GetWindowsFirewallLog - {e}')

            CTkMessagebox(title='Error',
                          message=f'Error: {e}',
                          icon='cancel')

    def Parse(self, event=None):

        try:

            '''
        
            Parse (self.Parse) function parses the log file based off data collect from the 'CollectInput' (self.CollectInput) function

            Event=None is to make it so pressing "ENTER" will activate the Parse button. The "event" is automatically passed with the "bind", setting None prevents error

            The function begins by validating entries (if provided) are acceptable entries and in proper format 

                - Utilizes the '.get()' method to collect entries

            After validating, a regular expression is created using the data collected from the 'CollectInput' (self.CollectInput) function

                - The log file is opened, all entries that match the regular expression pattern is collected and printed to the log box (in proper order)
            
            '''

            #Default regular expressions for part of log entries that the user isn't able to filter
            DefaultTime = r'\d{2}:\d{2}:\d{2}'
            DefaultSize = r'(?:\d+|-)'
            DefaultExtra= r'(?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-)'

            #DefaultPattern = re.compile(rb'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} (?:\w+-\w+-\w+|ALLOW|DROP) (?:\w+|-) \S+ \S+ (?:\d{1,5}|-) (?:\d{1,5}|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:SEND|RECEIVE|-)')

            logging.info(f'User Attempting to Parse Log File - self.Parse')

            logging.info(f'Validating "Date" Entry is in Proper Format (If Entry is Provided)')
            #If the 'Date' (self.Date) entry box is not empty
            if self.Date.get() != '':

                #Checking entry date to confirm proper format - datetime library - ValueError will be raised if invalid format
                datetime.strptime(self.Date.get(), '%Y-%m-%d') 

            logging.info(f'Validating "Action" Entry is a Valid Entry (If Entry is Provided)')

            #If the 'Action' (self.Action) entry box is not empty and doesn't equal any of the acceptable values ('ALLOW', 'DROP', 'INFO-EVENT-LOST')
            if (self.Action.get()).upper() != 'ALLOW' and (self.Action.get()).upper() != 'DROP' and (self.Action.get()).upper() != 'INFO-EVENT-LOST' and self.Action.get() != '':

                #Raises the Exception error - The error message is controlled by the ActionError (self.ActionError) function

                raise Exception(self.ActionError(self.Action.get()))
            
            logging.info(f'Validating "Source IP" Entry is a Valid Entry (If Entry is Provided)')

            #If the 'ScrIP' (self.SrcIP) entry box is not empty
            if self.SrcIP.get() != '':

                #Checking entry SrcIP to confirm proper format - ipaddress library - ipaddress.AddressValueError will be raised if invalid format
                ipaddress.ip_address(self.SrcIP.get())
            
            logging.info(f'Validating "Destiation IP" Entry is a Valid Entry (If Entry is Provided)')

            #If the 'DstIP' (self.DstIP) entry box is not empty
            if self.DstIP.get() != '':

                #Checking entry DstIP to confirm proper format - ipaddress library - ipaddress.AddressValueError will be raised if invalid format
                ipaddress.ip_address(self.DstIP.get())

            logging.info(f'Validating "Source Port" Entry is a Valid Entry (If Entry is Provided)')

            #If the 'SrcPort' (self.SrcPort) entry box is not empty and the entry is not within acceptable port range
            if self.SrcPort.get() != '' and 1 <= int(self.SrcPort.get()) >= 65535 and self.SrcPort.get() != '-':

                #Raises the Exception error - The error message is controlled by the PortError (self.PortError) function
                raise Exception(self.PortError(self.SrcPort.get()))
            
            logging.info(f'Validating "Destination port" Entry is a Valid Entry (If Entry is Provided)')

            #If the 'DstPort' (self.DstPort) entry box is not empty and the entry is not within acceptable port range
            if self.DstPort.get() != '' and 1 <= int(self.DstPort.get()) >= 65535 and self.DstPort.get() != '-':

                #Raises the Exception error - The error message is controlled by the PortError (self.PortError) function
                raise Exception(self.PortError(self.DstPort.get()))

            logging.info(f'Validating "Path" Entry is a Valid Entry (If Entry is Provided)')

            #If the 'Path' (self.Path) entry box is not empty and doesn't equal any of the acceptable values ('RECEIVE', 'SEND')
            if (self.Path.get()).upper() != 'RECEIVE' and (self.Path.get()).upper() != 'SEND' and self.Path.get() != '':

                #Raises the Exception error - The error message is controlled by the PathError (self.PathError) function
                raise Exception(self.PathError(self.Path.get()))



            try:

                logging.info(f'Collecting Search Index - Using self.CollectInput Function')

                #Collects data from the CollectInput (self.CollectInput) funuction
                GivenDate, GivenAction, GivenProtocol, GivenSrcIP, GivenDstIP, GivenSrcPort, GivenDstPort, GivenPath = self.CollectInput()

                logging.info(f'Creating String of Search Index in Proper Order')

                #Creates string in proper order (follows the order of all entries in Windows Firewall log)
                CreatedExpression = fr'{GivenDate} {DefaultTime} {GivenAction} {GivenProtocol} {GivenSrcIP} {GivenDstIP} {GivenSrcPort} {GivenDstPort} {DefaultSize} {DefaultExtra} {GivenPath}'
                
                logging.info(f'Encoding String to "utf-8" Format')

                #Encode the string using 'utf-8' format (required for regular expressions)
                ConvertExpression = CreatedExpression.encode('utf-8')

                logging.info(f'Creating Search Regular Expression')

                #Create the search regular expression using the 'utf-8' string/variable
                SearchExpression = re.compile(ConvertExpression)

                #Configuring the log box to allow inserting text
                self.LogBox.configure(state='normal')
                self.LogBox.delete('0.0', 'end')

                logging.info(f'Opening Log File - Searching For all Entries Matching Regular Expression')

                #Open the log file
                with open(self.LogPath, 'rb') as Log:

                    #Reads the full log file - stores it under the variable 'content'
                    content = Log.read()

                #Search for entries that match the created search regular expression - stores them in a list under the variable 'data'
                data = SearchExpression.findall(content)

                logging.info(f'Printing All Index Data into Log Box')

                #For every entry in the list 'data'
                for i in data:

                    #Insert the entry into the log box and inserts an empty line after
                    self.LogBox.insert('end', f"{i.decode('ascii')}\n")
                    self.LogBox.insert('end', '\n')

                #Configuring the log box to not allow inserting text
                self.LogBox.configure(state='disabled')

            #If the user selects the parse button without first providing a log file
            except FileNotFoundError as e: 

                logging.error(f'Error - self.Parse - User Attempted to Parse Without a Log File - {e}')

                CTkMessagebox(title='No Log File',
                              message=textwrap.dedent(f'No log file to parse. Please provide a log file first.'),
                              icon='cancel'
                              ) 

        #Occurs if 'SrcIP' and/or 'DstIP' is invalid - From validation earlier in the function
        except ipaddress.AddressValueError as e:

            logging.error(f'Error - self.Parse - Invalid Source/Destination IP Entry - {e}')

            CTkMessagebox(title='Invalid Input', 
                          message=textwrap.dedent(f'{e}'),
                          icon='cancel'
                          )
            
        #Occurs if 'Date' is invalid - From validation earlier in the function
        except ValueError as e:

            logging.error(f'Error - self.Parse - Invalid Date Entry - {e}')

            CTkMessagebox(title='Invalid Input', 
                          message=textwrap.dedent(f'{e}'),
                          icon='cancel'
                          )

        #Prevents "None" from being printed when other errors occur    
        except Exception: 

            pass

    def CollectInput(self):

        try:

            '''
        
            CollectInput (self.CollectInput) functions collects data in the filter entry boxes

            For each entry box, it first determines if any entry was provided:

                - If the entry box isn't empty - the variable for that box will be assigned the provided entry

                - If the entry box is empty - the variable for that box will be assigned the default regular expression 

            For example:

                - For the 'Date' entry box:

                    - If an entry filter was provided - the 'Date' variable will be assigned the entry

                    - If no entry filter was provided - the default regular expression '\\d{4}-\\d{2}-\\d{2}' (YYYY-mm-dd) is used
        
            '''

            logging.info(f'Collecting "Date" Entry (If Provided) - self.CollectInput')

            #Checks if the 'Date' (self.Date) entry box is not empty
            if self.Date.get() != '':

                logging.info(f'Using Provided "Date"')

                #If not empty, local variable 'Date' will equal the entry
                Date = fr'{self.Date.get()}'

            else:

                logging.info(f'No "Date" Entry Provided - Default Value Used')

                #If empty, default regular expression is used
                Date = r'\d{4}-\d{2}-\d{2}'

            logging.info(f'Collecting "Action" Entry (If Provided)')

            #Checks if the 'Action' (self.Action) entry box is not empty
            if self.Action.get() != '':

                logging.info(f'Using Provided "Action"')

                #If not empty, local variable 'Action' will equal the entry
                Action = fr'{(self.Action.get()).upper()}'

            else:

                logging.info(f'No "Action" Entry Provided - Default Value Used')

                #If empty, the default regular expression is used
                Action = r'(?:\w+-\w+-\w+|ALLOW|DROP)'

            logging.info(f'Collecting "Protocol" Entry (If Provided)')

            #Checks if the 'Protocol' (self.Protocol) entry box is not empty
            if self.Protocol.get() != '':

                logging.info(f'Using Provided "Protocol"')

                Protocol = fr'{self.Protocol.get().upper()}'

            else:

                logging.info(f'No "Protocol" Entry Provided - Default Value Used')

                #If empty, default regular expression is used
                Protocol = r'(?:\w+|-|\d)'

            logging.info(f'Collecting "Source IP" Entry (If Provided)')

            #Checks if the 'SrcIP' (self.SrcIP) entry box is not empty
            if self.SrcIP.get() != '':

                logging.info(f'Using Provided "Source IP"')

                #If not empty, local variable 'SourceIP' will equal the entry
                SourceIP = fr'{self.SrcIP.get()}'

            else:

                logging.info(f'No "Source IP" Entry Provided - Default Value Used')

                #If empty, the default regular expression is used
                SourceIP = r'\S+'

            logging.info(f'Collecting "Destination IP" Entry (If Provided)')

            #Checks if the 'DstIP' (self.DstIP) entry box is not empty
            if self.DstIP.get() != '':

                logging.info(f'Using Provided "Destination IP"')

                #If not empty, local variable 'DestinationIP' will equal the entry
                DestinationIP = fr'{self.DstIP.get()}'

            else:

                logging.info(f'No "Destination IP" Entry Provided - Default Value Used')

                #If empty, the default regular expression is used
                DestinationIP = r'\S+'

            logging.info(f'Collecting "Source Port" Entry (If Provided)')

            #Checks if the 'SrcPort' (self.SrcPort) entry box is not empty
            if self.SrcPort.get() != '':

                logging.info(f'Using Provided "Source Port"')

                #If not empty, local variable 'SourcePort' will equal the entry
                SourcePort = fr'{self.SrcPort.get()}'

            else:

                logging.info(f'No "Source Port" Entry Provided - Default Value Used')

                #If empty, the default regular expression is used
                SourcePort = r'(?:\d{1,5}|-)'

            logging.info(f'Collecting "Destination Port" Entry (If Provided)')

            #Checks if the 'DstPort' (self.DstPort) entry box is not empty
            if self.DstPort.get() != '':

                logging.info(f'Using Provided "Destination Port"')

                #If not empty, local variable 'DestinationPort' will equal the entry
                DestinationPort = fr'{self.DstPort.get()}'

            else:

                logging.info(f'No "Destination Port" Entry Provided - Default Value Used')

                #If empty, the default regular expression is used
                DestinationPort = r'(?:\d{1,5}|-)'

            logging.info(f'Collecting "Path" Entry (If Provided)')

            #Checks if the 'Path' (self.Path) entry box is not empty
            if self.Path.get() != '':

                logging.info(f'Using Provided "Path"')

                #If not empty, local variable 'LogPath' will equal the entry
                LogPath = fr'{(self.Path.get()).upper()}'

            else:

                logging.info(f'No "Path" Entry Provided - Default Value Used')

                #If empty, the default regular expression is used
                LogPath = r'(?:SEND|RECEIVE|-)'

            logging.info(f'Returning Entries Collected - self.CollectInput')

            #Returns all variables - following the order of each entry in a Windows Firewall log
            return Date, Action, Protocol, SourceIP, DestinationIP, SourcePort, DestinationPort, LogPath  

        #Handles any errors
        except Exception as e:

            logging.error(f'Error - self.CollectInput - {e}')

            print(f'{e}') 


    def CreateStatisticWindow(self, choice):

        try:

            '''
            
            CreateStatisticWindow (self.CreateStatisticWindow) function is responsible for either creating the statistic window or lifting/focusing an already existing statistics window

            The function executes when the user selects an option from the 'Statistics' option menu

            The parameter 'choice' is the option that the user selected from the option menu

            '''

            #Makes 'Statistics' always be shown on option menu - Even after the user selects an option
            self.optionmenu.set('Statistics')

            #'self.toplevel_window is None' is to check if a top-level window has been created already - self.toplevel_window.winfo_exists() results True if a window exists or False if it's been destroyed
            if self.toplevel_window is None or not self.toplevel_window.winfo_exists():

                #If no toplevel_window - execute the Statistics class to create a statistics window - Arguments: parameter 'choice' and global variable self.LogPath
                self.toplevel_window = Statistics(choice, self.LogPath)  

            else:

                #If a toplevel_window already exists - if the user attempts to create a new statistic window for a statistic when that statistic window already exists
                if self.toplevel_window.title() == f'{choice} Statistics':

                        #A window already exists - the window is lifted and focused
                        self.toplevel_window.after(100, self.toplevel_window.lift)
                        self.toplevel_window.after(100, self.toplevel_window.focus)

                else:

                    #If a toplevel_window already exists but the user is attempting to open a statistic window for a different statistic - Execute the Statistics class to create a statistics window - Arguments: parameter 'choice' and global variable self.LogPath
                    self.toplevel_window = Statistics(choice, self.LogPath)

        #Handle any errors
        except Exception as e:

            logging.error(f'Error - self.CreateStatisticWindow - {e}')

            print(f'{e}')

    def CreateAboutHelpWindow(self):

        try:

            '''
            
            CreateAboutHelpWindow (self.CreateAboutHelpWindow) function is responsible for creating the About/Help window

            '''

            logging.info(f'Creating About/Help Window - self.CreateAboutHelpWindow')

            #'self.toplevel_window is None' is to check if a top-level window has been created already - self.toplevel_window.winfo_exists() results True if a window exists or False if it's been destroyed
            if self.toplevel_window is None or not self.toplevel_window.winfo_exists():

                #If no toplevel_window - execute the AboutHelpPage class to create a About/Help window 
                self.toplevel_window = AboutHelpPage()

            else:

                #If a toplevel_window already exists - if the user attempts to create a new About/Help window but one already exists
                if self.toplevel_window.title() == f'About and Help Page':

                    #A window already exists - the window is lifted and focused
                    self.toplevel_window.after(100, self.toplevel_window.lift)
                    self.toplevel_window.after(100, self.toplevel_window.focus)

        #Handle any errors
        except Exception as e:

            logging.error(f'Error - self.CreateAboutHelpWindow - {e}')

            print(f'{e}')

    def PathError(self, Input):

        '''
        
        PathError (self.PathError) function manages the error window creation from the Parse (self.Parse) function
        
        '''

        logging.error(f'Invalid "Path" Provided ({Input}) - self.PathError')

        CTkMessagebox(title='Invalid Input', message=textwrap.dedent(f'Invalid Path Input. Must be SEND or RECEIVE.'), icon='cancel')

    def ActionError(self, Input):

        '''
        
        ActionError (self.ActionError) function manages the error window creation from the Parse (self.Parse) function

        '''

        logging.error(f'Invalid "Action" Provided ({Input}) - self.ActionError')

        CTkMessagebox(title='Invalid Input', message=textwrap.dedent(f'Invalid Action Input. Must be ALLOW or DROP.'),icon='cancel')

    def PortError(self, Input):

        '''
        
        PortError (self.PortError) function manages the error window creation from the Parse (self.Parse) function
        
        '''

        logging.error(f'Invalid "Port" Provided ({Input}) - self.PortError')

        CTkMessagebox(title='Invalid Input', message=textwrap.dedent(f'Invalid Port Entry. Port must be between 1 and 65535.'), icon='cancel')

            
    def ConfirmClose(self):

        '''
        
        ConfirmClose (self.ConfirmClose) function executes when the user attempts to close the main window

        The purpose is to confirm the user is wanting to exit the program

        '''

        #Pop-up windows confirming the user wants to exit the program
        quit_confirm = CTkMessagebox(title='Confirmation',
                                 message=f'Are you sure you want to quit?',
                                 icon='cancel',
                                 option_1='No',
                                 option_2='Yes')
        
        #Variable that holds the user's response - Either 'Yes' or 'No'
        response = quit_confirm.get()

        logging.info(f'User Attempting to Exit Program - Confirming User Choice')

        #If the user selects 'Yes'
        if response == 'Yes':

            #Main window is destroyed - Program exited
            self.destroy()

            logging.info(f'User Exited Program - Selected Yes')

        #If the user selects 'No'
        elif response == 'No':

            #Nothing occurs, the pop-up window closes and user is back to the main window
            pass

            logging.info(f'User Resumed Program - Selected No')

    def UpdateTime(self):

        try:

            '''
            
            UpdateTime (self.UpdateTime) function is responsible for updating the time on the main window
            
            '''
            #Variable containing the users local time in H:M:S PM/AM format (24hr Clock)
            self.TimeString = time.strftime('%H:%M:%S %p')

            #Configure 'self.TimeTitle' frame to contain the variable 'self.TimeString'
            self.TimeTitle.configure(text=self.TimeString)

            #After 1000ms (1 second) run this function again - results in an active/live clock on the main window
            self.TimeTitle.after(1000, self.UpdateTime)

        #Handle any errors
        except Exception as e:

            logging.error(f'Error - self.UpdateTime - {e}')

            print(f'{e}')

    def GetWindowSize(self):

        try:

            '''
            
            GetWindowSize (self.GetWindowSize) function is responsible for creating the dimensions of the main window

            The dimensions are determined based off the resolution/dimensions of the users screen
            
            '''

            screenWidth = self.winfo_screenwidth()
            screenHeight = self.winfo_screenheight()

            windowWidth = int(screenWidth * 0.8)
            windowHeight = int(screenHeight * 0.8)

            x = int((screenWidth - windowWidth) / 2)
            y = int((screenHeight - windowHeight) / 2)


            return f'{windowWidth}x{windowHeight}+{x}+{y}'
        
        #Handles any errors
        except Exception as e:

            logging.error(f'Error - self.GetWindowSize - {e}')

            print(f'{e}')
    
class Statistics(customtkinter.CTkToplevel):

    def __init__(self, filter, file):

        try:

            '''
            
            Statistics class contains:

                - The creation of the statistics window 
                
                    - the dimensions of the window is configured using the 'self.GetStatWindowSize' function

                    - the window title is configured

                    - configuring columns and rows - as .grid is used to place object's/widget's

                    - 'filter' parameter is the statistic option the user selected - 'file' parameter is the file path of the log file
                
                
                - The creation and placing of all the object's/widget's on the statistic window

                    - buttons, frames, labels

                    - majority of these execute a function (command variable) when interacted with

                    
                - Functions that are executed when the user interacts with the window:

                    - The 'Next' and 'Previous' buttons will change the page for the statistics in the frame

                    - The graph buttons will create the desired graph/chart for further analysis - Also available to be downloaded

            
            '''

            logging.info(f'Creating Statistics Window - self.Statistics')

            super().__init__()

            #Set window dimensions
            self.geometry(self.GetStatWindowSize())

            #Set window title 
            self.title(f'{filter} Statistics')

            #Set variable holding the log file path
            self.LogFile = file

            #Set variable holding the statistic filter the user selected
            self.FilterType = filter

            #Commands to lift the new window to the front and focus the window
            self.after(100, self.lift)
            self.after(100, self.focus)

            #Configure columns on statistics window
            self.grid_columnconfigure(0, weight=1, minsize=0) #Data Frame - Previous Button
            self.grid_columnconfigure(1, weight=1, minsize=0) #Data Frame
            self.grid_columnconfigure(2, weight=1, minsize=0) #Data Frame - Next Button
            self.grid_columnconfigure(3, weight=1, minsize=0) #Pie Chart Button - Bar Graph Button
            self.grid_columnconfigure(4, weight=1, minsize=0) #Pie Chart Button - Bar Graph Button

            self.grid_rowconfigure(0, weight=1, minsize=30) #Data Frame
            self.grid_rowconfigure(1, weight=1, minsize=30) #Data Frame
            self.grid_rowconfigure(2, weight=1, minsize=30) #Data Frame
            self.grid_rowconfigure(3, weight=1, minsize=30) #Data Frame - Pie Chart Button
            self.grid_rowconfigure(4, weight=1, minsize=30) #Data Frame - Bar Graph Button
            self.grid_rowconfigure(5, weight=1, minsize=50) #Data Frame
            self.grid_rowconfigure(6, weight=1, minsize=50) #Data Frame
            self.grid_rowconfigure(7, weight=1, minsize=50) #Previous Button - Next Button

            #Creating and placing the data frame that holds the statistical data
            self.DataFrame = customtkinter.CTkFrame(self, corner_radius=20, height=550, width=500)
            self.DataFrame.grid(row=0, rowspan=7, column=0, columnspan=3, sticky='nesw', pady=(25,0), padx=(25,0))

            #Configure columns on DataFrame (self.DataFrame)
            self.DataFrame.grid_columnconfigure(0, weight=1, minsize=225)
            self.DataFrame.grid_columnconfigure(1, weight=1, minsize=225)
            self.DataFrame.grid_columnconfigure(2, weight=1, minsize=225)

            #Prevents the frame from resizing when data is implemented
            self.DataFrame.grid_propagate(False)

            #Creating and placing Statistic Title
            self.WindowTitle = customtkinter.CTkLabel(self, text=f'{self.FilterType}', font=('Roboto', 80))
            self.WindowTitle.grid(row=0, rowspan=2, column=3, columnspan=2)

            #Create and place the statistic headers in the frame
            self.FirstHeader = customtkinter.CTkLabel(self.DataFrame, text=self.FilterType, font=('Arial', 16)).grid(row=0, column=0, padx=15, pady=(15,0), sticky='w')
            self.SecondHeader = customtkinter.CTkLabel(self.DataFrame, text='Total Amount', font=('Arial', 16)).grid(row=0, column=1, padx=5, pady=(15,0), sticky='nesw')
            self.ThirdHeader = customtkinter.CTkLabel(self.DataFrame, text='% of Total Packets', font=('Arial', 16)).grid(row=0, column=2, padx=5, pady=(15,0), sticky='nesw')

            #Create and place the divider in the frame
            self.HeaderDivide = customtkinter.CTkLabel(self.DataFrame, text='-' * 215, font=('Arial', 16)).grid(row=1, column=0, columnspan=4, sticky='w')

            #Create and place the 'Pie Chart' button in the window
            self.PieChartButton = customtkinter.CTkButton(master=self, text='Pie Chart', width=300, height=50, command=self.DataPieChart, corner_radius=10, font=('Roboto', 16))
            self.PieChartButton.grid(row=3, column=3, columnspan=2, padx=25)

            #Create and place the 'Bar Graph' buttin on the window
            self.BarGraphButton = customtkinter.CTkButton(master=self, text='Bar Graph', width=300, height=50, command=self.DataBarGraph, corner_radius=10, font=('Roboto', 16))
            self.BarGraphButton.grid(row=4, column=3, columnspan=2, padx=25)

            #Create and place the 'Previous' and 'Next' button on the window
            self.PreviousButton = customtkinter.CTkButton(master=self, text='Previous', command=self.PreviousText, font=('Roboto', 16), width=200, height=35).grid(row=7, column=0, pady=25, padx=25, stick='wn')
            self.NextButton = customtkinter.CTkButton(master=self, text='Next', command=self.NextText, font=('Roboto', 16), width=200, height=35).grid(row=7, column=2, pady=25, stick='en')

            #Variable that holds the data returned from the 'CollectDataOccurances' (self.CollectDataOccurances) function - Variable to be used multiple times
            self.Data = self.CollectDataOccurances() 

            #The Index of Data in the Dictionary to Display in Statistics Window - Changes when "Next\Previous" Pages
            self.StatPage = 0 

            #Copy of the "Data" variable, as we don't want to change the original variable
            CollectedData = self.Data.copy() 

            #Gathering the total amount of selected filter type - ex. the total amount of SrcIPs - Will be used to determine the percentage of every statistic 
            self.totalCount = 0 

            #For every pair of value stored in the dictionary (stored under the variable 'CollectedData' - Copy of 'self.Data' - Dictionary returned from 'self.CollectDataOccurances' function)
            for i in CollectedData.values():
                
                #Add the value to the total count 'self.totalCount'
                self.totalCount += i

            #List to hold chunks of 10 key/value pairs
            self.chunk_data = []

            #Performing Splitting Dictionary Into Groups of 10 to Show 10 per page in Statistics Page
            while len(CollectedData) > 0: 
                
                #Collect 10
                TenChunk = list(CollectedData.items())[:10]
                
                #If 'TenChunk' variable is empty - break the while loop
                if not TenChunk:

                    break

                #Convert back to list
                TenDict = dict(TenChunk)
                
                #Add the list of 10 to the list
                self.chunk_data.append(TenDict)
                
                for key, _ in TenChunk:

                    #Delete the already appended data from the original list
                    del CollectedData[key]

            #Variable to hold the page number of statistics
            self.PageNum = 1

            #Creating and placing the label to hold page information
            self.PageCounter = customtkinter.CTkLabel(master=self, text=f'Page {self.PageNum} of {len(self.chunk_data)}', font=('Arial', 16))
            self.PageCounter.grid(row=7, column=1, pady=25)

            #Statistics to begin being displayed on row 2 onward
            row = 2

            #For key, value in index 0 in the 'self.chunk_data' list (which is the first list of 10)
            for k, v in self.chunk_data[self.StatPage].items():

                #Creates and places the statistic
                self.Stat = customtkinter.CTkLabel(self.DataFrame, text=k, font=('Arial', 14))
                self.Stat.configure(text=k)
                self.Stat.grid(row=row, column=0, padx=15, pady=9, sticky='w')

                #Creates and places the progress/stat bar
                self.StatBar = customtkinter.CTkProgressBar(self.DataFrame, orientation='horizontal', width=200)
                self.StatBar.set(v / self.totalCount)
                self.StatBar.grid(row=row, column=1, padx=20, pady=9)

                #Holds the percentage conversion
                self.Percentage = (v / self.totalCount) * 100

                #Creates and places the statistic info
                self.StatInfo = customtkinter.CTkLabel(self.DataFrame, text=f'{self.Percentage:.1f}% ({v})', font=('Arial', 14))
                self.StatInfo.configure(text=f'{self.Percentage:.1f}% ({v})')
                self.StatInfo.grid(row=row, column=2, sticky='nesw', padx=15, pady=9)

                #Add 1 to the row number - as the loop goes again to create and place the second statistic the items with be placed in the next row
                row += 1

            logging.info(f'First Set of Statistics Displayed')

        #This error is automatically raised if the user selects a 'Statistics' filter, without yet providing a log file
        #Though, its being handled by the 'FileNotFoundError' exception in the 'CollectDataOccurances' function
        except AttributeError as e:

            pass

        #Handles any errors
        except Exception as e:

            logging.error(f'Error - self.Statistics - {e}')

            print(f'{e}')

    def CollectDataOccurances(self):

        try:

            '''
        
            CollectDataOccurances (self.CollectDataOccurances) function collects the unique occurances of the specified statistic filter

            Example:

                - User selects 'Action' from statistic option menu

                - The variable DataToFilter will equal the regular expression to have the Action of every log entry in a group

                - The log file is opened and all data is read using the regular expression

                - From the collect group, add each to a dictionary with value being equal to the number of times it occurs in the log

                    - ex {ALLOW: 121, DROP: 106}

            '''

            logging.info(f'Collecting Statistic Data ({self.FilterType}) - self.CollectDataOccurances')

            #If the user selected 'Source IP' or 'Destination IP' from the option menu
            if self.FilterType == 'Source IP' or self.FilterType == 'Destination IP':

                #'DataToFilter' variable set to regular expression for IPs
                DataToFilter = re.compile(rb'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} (?:\w+-\w+-\w+|ALLOW|DROP) (?:\w+|-|\d) (\S+) (\S+) (?:\d{1,5}|-) (?:\d{1,5}|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:SEND|RECEIVE|)')

            #If the user selected 'Source Port' or 'Destination Port' from the option menu
            if self.FilterType == 'Source Port' or self.FilterType == 'Destination Port':

                #'DataToFilter' variable set to regular expression for ports
                DataToFilter = re.compile(rb'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} (?:\w+-\w+-\w+|ALLOW|DROP) (?:\w+|-|\d) \S+ \S+ (\d{1,5}|-) (\d{1,5}|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:SEND|RECEIVE|)')

            #If the user selected 'Action' from the option menu
            if self.FilterType == 'Action':

                #'DataToFilter' variable set to regular expression for action
                DataToFilter = re.compile(rb'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} (\w+-\w+-\w+|ALLOW|DROP) (?:\w+|-|\d) \S+ \S+ (?:\d{1,5}|-) (?:\d{1,5}|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:SEND|RECEIVE|-)')

            #If the user selected 'Protocol' from the option menu
            if self.FilterType == 'Protocol':

                #'DataToFilter' variable set to regular expression for protocol
                DataToFilter = re.compile(rb'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} (?:\w+-\w+-\w+|ALLOW|DROP) (\w+|-|\d) \S+ \S+ (?:\d{1,5}|-) (?:\d{1,5}|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:SEND|RECEIVE|-)')

            #Open the log file
            with open (self.LogFile, 'rb') as f:

                #Read all the content
                content = f.read()

            #Searching the text using the predetermined regular expression
            ParsedData = DataToFilter.findall(content)

            #Dictionary to hold the data found and their occurences 
            ReturnData = {}

            #If the user selected 'Source IP' from the option menu
            if self.FilterType == 'Source IP':

                #For data collected from the regular expression
                for i in ParsedData:

                    #Decode the data
                    SrcIP = i[0].decode('ascii')

                    #If it equals '-' skip
                    if SrcIP == '-':

                        continue

                    #If the data is not already in the dictionary - add it and have it equal 1
                    elif SrcIP not in ReturnData.keys():

                        ReturnData[SrcIP] = 1

                    #If it already exists in the dictionary - collect the value and add 1
                    elif SrcIP in ReturnData.keys():

                        amount1 = ReturnData[SrcIP]
                        amount1 += 1
                        ReturnData[SrcIP] = amount1

                #Order the dictionary from greatest to least
                OrderedData = {key: value for key, value in sorted(ReturnData.items(), key=lambda item: item[1], reverse=True)}

            #If the user selected 'Destination IP' from the option menu
            if self.FilterType == 'Destination IP':

                #For data collected from the regular expression
                for i in ParsedData:

                    #Decode the data
                    DstIP = i[1].decode('ascii')

                    #If it equals '-' skip
                    if DstIP == '-':

                        continue

                    #If the data is not already in the dictionary - add it and have it equal 1
                    elif DstIP not in ReturnData.keys():

                        ReturnData[DstIP] = 1

                    #If it already exists in the dictionary - collect the value and add 1
                    elif DstIP in ReturnData.keys():

                        amount2 = ReturnData[DstIP]
                        amount2 += 1
                        ReturnData[DstIP] = amount2

                #Order the dictionary from greatest to least
                OrderedData = {key: value for key, value in sorted(ReturnData.items(), key=lambda item: item[1], reverse=True)}

            #If the user selected 'Source Port' from the option menu
            if self.FilterType == 'Source Port':

                #For data collected from the regular expression
                for i in ParsedData:

                    #Decode the data
                    SrcPort = i[0].decode('ascii')

                    #If it equals '-' skip
                    if SrcPort == '-':

                        continue

                    #If the data is not already in the dictionary - add it and have it equal 1
                    elif SrcPort not in ReturnData.keys():

                        ReturnData[SrcPort] = 1

                    #If it already exists in the dictionary - collect the value and add 1
                    elif SrcPort in ReturnData.keys():

                        amount3 = ReturnData[SrcPort]
                        amount3 += 1
                        ReturnData[SrcPort] = amount3

                #Order the dictionary from greatest to least
                OrderedData = {key: value for key, value in sorted(ReturnData.items(), key=lambda item: item[1], reverse=True)}

            #If the user selected 'Destination Port' from the option menu
            if self.FilterType == 'Destination Port':

                #For data collected from the regular expression
                for i in ParsedData:

                    #Decode the data
                    DstPort = i[1].decode('ascii')

                    #If it equals '-' skip
                    if DstPort == '-':

                        continue
                    
                    #If the data is not already in the dictionary - add it and have it equal 1
                    elif DstPort not in ReturnData.keys():

                        ReturnData[DstPort] = 1

                    #If it already exists in the dictionary - collect the value and add 1
                    elif DstPort in ReturnData.keys():

                        amount4 = ReturnData[DstPort]
                        amount4 += 1
                        ReturnData[DstPort] = amount4

                #Order the dictionary from greatest to least
                OrderedData = {key: value for key, value in sorted(ReturnData.items(), key=lambda item: item[1], reverse=True)}

            #If the user selected 'Action' from the option menu
            if self.FilterType == 'Action':

                #For data collected from the regular expression
                for i in ParsedData:

                    #Decode the data
                    Act = i.decode('ascii')

                    #If it equals '-' skip
                    if Act == '-':

                        continue

                    #If the data is not already in the dictionary - add it and have it equal 1
                    elif Act not in ReturnData.keys():

                        ReturnData[Act] = 1

                    #If it already exists in the dictionary - collect the value and add 1
                    elif Act in ReturnData.keys():

                        amount5 = ReturnData[Act]
                        amount5 += 1
                        ReturnData[Act] = amount5

                #Order the dictionary from greatest to least
                OrderedData = {key: value for key, value in sorted(ReturnData.items(), key=lambda item: item[1], reverse=True)}

            #If the user selected 'Protocol' from the option menu
            if self.FilterType == 'Protocol':

                #For data collected from the regular expression
                for i in ParsedData:

                    #Decode the data
                    Act = i.decode('ascii')

                    #If it equals '-' skip
                    if Act == '-':

                        continue

                    #If the data is not already in the dictionary - add it and have it equal 1
                    elif Act not in ReturnData.keys():

                        ReturnData[Act] = 1

                    #If it already exists in the dictionary - collect the value and add 1
                    elif Act in ReturnData.keys():

                        amount5 = ReturnData[Act]
                        amount5 += 1
                        ReturnData[Act] = amount5

                #Order the dictionary from greatest to least
                OrderedData = {key: value for key, value in sorted(ReturnData.items(), key=lambda item: item[1], reverse=True)}

            logging.info(f'Data Collected - Returning Dictionary')

            #Return the ordered dictionary
            return OrderedData

        #If the user selects a "Statistics" filter without yet providing a log. 
        except FileNotFoundError as e: 
                
                self.destroy()

                logging.error(f'Error - No Log File Provided - self.CollectDataOccurances - {e}')

                CTkMessagebox(title='No Log File', 
                          message=textwrap.dedent(f'No log file provided. Please provide a log file first.'),
                          icon='cancel'
                          )

        #Handles any errors
        except Exception as e:

            logging.error(f'Error - self.CollectDataOccurances = {e}')

            print(f'{e}')

    def DataPieChart(self):

        try:

            '''
            
            DataPieChart (self.DataPieChart) function is responsible for creating and presenting a pie chart when the user selects the Pie Chart button

            Utilizes the global variable 'self.Data' that holds the data from the 'self.CollectDataOccurances' function

            The chart is based off the first 5 entries from the data - Everything else is labeled at 'Other'
            
            
            '''

            logging.info(f'Creating Data Pie Chart ({self.FilterType}) - self.DataPieChart')

            #Local variable to hold the data of the 'self.Data' global variable
            data = self.Data

            #Dimensions of chart window
            WindowWidth = 12
            WindowHeight = 6

            #Hold all the keys in the data
            type = []

            #Hold the keys corresponding values
            amount = []

            #For all key, value paris in the data - append them to the necessary lists
            for k, v in data.items():

                type.append(k)

                amount.append(v)

            #If there are 6 or more entries for the given statistic
            if len(type) >= 6:

                #Variable to hold the total of all the values 
                totalDataCount = 0 

                #Add the total from the sixth entry to the end
                for i in amount[5:]:

                    totalDataCount += i

                #Labels holding the key - Data holding the corresponding value 
                labels = [type[0], type[1], type[2], type[3], type[4], 'Other']
                data = [amount[0], amount[1], amount[2], amount[3], amount[4], totalDataCount]

            #Else is executed if there are less than 6 entries for that given statistic
            else:

                labels = type

                data = amount

            #Generating subplots
            fig, ax = plt.subplots(figsize=(WindowWidth, WindowHeight))

            #Set window background to black
            fig.patch.set_facecolor('black')

            #Set axis background to black
            ax.set_facecolor('black')

            #Generating the pie chart and slice colors
            slices, texts, datatexts = ax.pie(data, labels=labels, colors=['darkblue', 'darkorange', 'darkgreen', 'darkred', 'blueviolet', 'saddlebrown'], autopct='%1.1f%%', 
                                            wedgeprops={'edgecolor': 'white', 'linewidth': 1.5})
            
            #Configure color and fontsize of statistic keys
            for text in texts:

                text.set_color('white')

                text.set_fontsize(12)

            #Configure color, fontsize, and weight of values 
            for datatext in datatexts:

                datatext.set_color('black')

                datatext.set_fontsize(12)

                datatext.set_fontweight('bold')

            #Configure the title of chart
            ax.set_title(self.FilterType, color='white', fontsize=16)
            ax.axis('equal')

            #Display the chart
            plt.tight_layout()
            plt.show()

            logging.info(f'Data Pie Chart Displayed ({self.FilterType})')

        #Handle any errors
        except Exception as e:

            logging.error(f'Error - self.DataPieChart - {e}')

            print(f'{e}')

    def DataBarGraph(self):

        try:

            '''
            
            DataBarGraph (self.DataBarGraph) function is responsible for creating and presenting a bar graph when the user selects the Bar Graph button

            Utilizes the global variable 'self.Data' that holds the data from the 'self.CollectDataOccurances' function

            The chart is based off the first 5 entries from the data - Everything else is labeled at 'Other'
            
            
            '''

            logging.info(f'Creating Data Bar Graph ({self.FilterType}) - self.DataBarGraph')

            #Local variable to hold the data of the 'self.Data' global variable
            data = self.Data

            #Dimensions of graph window
            WindowWidth = 12
            WindowHeight = 6

            #Hold all the keys in the data
            type = []

            #Hold the keys corresponding values
            amount = []

            #For all key, value paris in the data - append them to the necessary lists
            for k, v in data.items():

                type.append(k)

                amount.append(v)

            #If there are 6 or more entries for the given statistic
            if len(type) >= 6:

                #Variable to hold the total of all the values
                totalDataCount = 0 

                #Add the total from the sixth entry to the end
                for i in amount[5:]:

                    totalDataCount += i

                #Labels holding the key - Data holding the corresponding value
                labels = [type[0], type[1], type[2], type[3], type[4], 'Other']
                data = [amount[0], amount[1], amount[2], amount[3], amount[4], totalDataCount]

            #Else is executed if there are less than 6 entries for that given statistic
            else:

                labels = type

                data = amount

            #Generating subplots
            fig, ax = plt.subplots(figsize=(WindowWidth, WindowHeight))

            #Set window background to black
            fig.patch.set_facecolor('black')

            #Set axis background to black
            ax.set_facecolor('black')

            # X-axis tick labels
            ax.tick_params(axis='x', colors='white') 

            # Y-axis tick labels
            ax.tick_params(axis='y', colors='white') 

            # X-axis label text
            ax.xaxis.label.set_color('white') 

            # Y-axis label text
            ax.yaxis.label.set_color('white')  

            #Set the axis title to white
            ax.title.set_color('white')

            #Set bottom border to white
            ax.spines['bottom'].set_color('white') 

            #Set left border to white
            ax.spines['left'].set_color('white')

            #Generating bar graph
            DataBars = ax.bar(labels, data, color=['darkblue', 'darkorange', 'darkgreen', 'darkred', 'blueviolet', 'saddlebrown'], edgecolor='white')

            #For each bar in the graph - Get the height of the bar - Place the corresponding data/text in the middle of the bar
            for bar in DataBars:

                height = bar.get_height()

                ax.text(bar.get_x() + bar.get_width() / 2., height / 2, f'{height}', ha='center', va='center', color='white', fontweight='bold')

            #Set bar graph title
            ax.set_title(self.FilterType)

            #Set label of X-axis
            ax.set_xlabel(f'{self.FilterType}\'s')

            #Set label of Y-axis
            ax.set_ylabel('Total Amount')

            #Display the graph
            plt.tight_layout()
            plt.show()

            logging.info(f'Data Bar Graph Displayed ({self.FilterType})')

        #Handles any errors
        except Exception as e:

            logging.error(f'Error - self.DataBarGraph - {e}')

            print(f'{e}')

    def NextText(self):

        try:

            '''

            NextText (self.NextText) function is responsible for changing the page of statistics in the statistics window - Executed when the 'Next' button is pressed

            The global variable 'self.StatPage' holding the index of the list 'self.chunk_data' that contains lists of 10 of the chosen statistic

            The UpdateText (self.UpdateText) function is utilized 

            '''

            logging.info(f'Next Text Page Button Pressed - self.NextText')

            #Confirms the index isn't at the end of the list
            if self.StatPage < len(self.chunk_data) - 1:

                #The index value is increased by one
                self.StatPage += 1

                #'self.UpdateText' function is executed
                self.UpdateText()

                #'self.IncreasePageNum()' function is executed
                self.IncreasePageNum()

        #Handles any errors
        except Exception as e:

            logging.error(f'Error - self.NextText - {e}')

            print(f'{e}')

    def PreviousText(self):

        try:

            '''
            
            PreviousText (self.PreviousText) function is responsible for changing the page of the statistics in the statistics window - Executed when the 'Previous' button is pressed

            The global variable 'self.StatPage' holding the index of the list 'self.chunk_data' that contains lists of 10 of the chosen statistic

            The UpdateText (self.UpdateText) function is utilized
            
            '''

            logging.info(f'Previous Text Page Button Pressed - self.PreviousText')

            #Confirms the index isn't at 0 - As there is no more previous page/data to display
            if self.StatPage > 0:

                #The index value is decreased by one
                self.StatPage -= 1

                #Handles any errors
                self.UpdateText()

                #'self.DecreasedPageNum()' function is executed
                self.DecreasePageNum()

        #Handles any errors
        except Exception as e:

            logging.error(f'Error - self.PreviousText - {e}')

            print(f'{e}')

    def UpdateText(self):
            
            try:

                '''
                
                UpdateText (self.UpdateText) function is responsible for deleting all the widgets in 'self.DataFrame' and placing the updated statistics

                Begins by deleting (destroying) all the widgets already present in the frame

                Begins the same process as prior to place the new/updated statistics in the frame
                
                '''

                logging.info(f'Updating Text on Statistic Window - self.UpdateText')
            
                #Destroy all the widgets in the frame
                for widgets in self.DataFrame.winfo_children():

                    widgets.destroy()

                #Create and place the headers in the frame
                self.FirstHeader = customtkinter.CTkLabel(self.DataFrame, text=self.FilterType, font=('Arial', 16)).grid(row=0, column=0, padx=15, pady=(15,0), sticky='w')
                self.SecondHeader = customtkinter.CTkLabel(self.DataFrame, text='Total Amount', font=('Arial', 16)).grid(row=0, column=1, padx=5, pady=(15,0), sticky='nesw')
                self.ThirdHeader = customtkinter.CTkLabel(self.DataFrame, text='% of Total Packets', font=('Arial', 16)).grid(row=0, column=2, padx=5, pady=(15,0), sticky='nesw')

                #Create and place the header divider in the frame
                self.HeaderDivide= customtkinter.CTkLabel(self.DataFrame, text='-' * 215, font=('Arial', 16)).grid(row=1, column=0, columnspan=4, sticky='w')    

                #Statistics to begin being displayed on row 2 onward
                row = 2

                #For key, value in index 0 in the 'self.chunk_data' list (which is the first list of 10)
                for k, v in self.chunk_data[self.StatPage].items():

                    #Creates and places the statistic
                    self.Stat = customtkinter.CTkLabel(self.DataFrame, text=k, font=('Arial', 14))
                    self.Stat.configure(text=k)
                    self.Stat.grid(row=row, column=0, padx=15, pady=9, sticky='w')

                    #Creates and places the progress/stat bar
                    self.StatBar = customtkinter.CTkProgressBar(self.DataFrame, orientation='horizontal', width=200)
                    self.StatBar.set(v / self.totalCount)
                    self.StatBar.grid(row=row, column=1, padx=20, pady=9)

                    #Holds the percentage conversion
                    self.PercentageIP = (v / self.totalCount) * 100

                    #Creates and places the statistic info
                    self.StatInfo = customtkinter.CTkLabel(self.DataFrame, text=f'{self.PercentageIP:.1f}% ({v})', font=('Arial', 14))
                    self.StatInfo.configure(text=f'{self.PercentageIP:.1f}% ({v})')
                    self.StatInfo.grid(row=row, column=2, sticky='nesw', padx=15, pady=9)

                    #Adds 1 to the row number - as the loop goes again to create and place the second statistic the items will be placed in the next row
                    row += 1

                logging.info(f'Text Updated on Statistic Window')

            #Handles any errors
            except Exception as e:

                logging.error(f'Error - self.UpdateText - {e}')

                print(f'{e}')

    def IncreasePageNum(self):

        try:

            '''
            
            IncreasePageNum (self.IncreasePageNum) function is responsible for Increasing and Updating the Page Number Info

            '''

            logging.info(f'Updating Statistic Page Number Info - self.IncreasePageNum')

            self.PageNum += 1

            self.PageCounter.configure(text=f'Page {self.PageNum} of {len(self.chunk_data)}')

        #Handles any errors
        except Exception as e:

            logging.error(f'Error - self.IncreasePageNum - {e}')

            print(f'{e}')

    def DecreasePageNum(self):

        try:

            '''
            
            DecreasePageNum (self.IncreasePageNum) function is responsible for Decreasing and Updating the Page Number Info

            '''

            logging.info(f'Updating Statistic Page Number Info - self.DecreasePageNum')

            self.PageNum -= 1

            self.PageCounter.configure(text=f'Page {self.PageNum} of {len(self.chunk_data)}')

        #Handles any errors
        except Exception as e:

            logging.error(f'Error - self.DecreasePagenum - {e}')

            print(f'{e}')

    def GetStatWindowSize(self):

        try:

            '''
            
            GetStatWindowSize (self.GetStatWindowSize) function is responsible for creating the dimensions of the statistics window

            The dimensions are determined based off the resolution/dimensions of the users screen
            
            '''

            screenWidth = self.winfo_screenwidth()
            screenHeight = self.winfo_screenheight()

            windowWidth = int((screenWidth * 0.75))
            windowHeight = int((screenHeight * 0.65))

            x = int((screenWidth - windowWidth) / 2) 
            y = int((screenHeight - windowHeight) / 2)


            return f'{windowWidth}x{windowHeight}+{x}+{y}'
        
        #Handles any errors
        except Exception as e:

            logging.error(f'Error - self.GetStatWindowSize - {e}')

            print(f'{e}')
    

class AboutHelpPage(customtkinter.CTkToplevel):

    def __init__(self):

        try:

            '''
        
            AboutHelpPage (self.AboutHelpPage) class is responsible for creating the About/Help window

            The window contains a title and a button that will open a the users browser and open the GitHub page

            '''

            logging.info(f'Creating About/Help Window - self.AboutHelpPage')

            super().__init__()

            #Set window dimensions and window title
            self.geometry(self.GetAboutHelpWindowSize())
            self.title('About and Help Page')

            #Prevent the window size from being changed
            self.resizable(False, False)

            #Lift and focus the window 
            self.after(100, self.lift)
            self.after(100, self.focus)

            #Configure column for the window
            self.grid_columnconfigure(0, weight=1, minsize=0) #HelpAboutTitle and GitHubButton

            #Configure rows for the window
            self.grid_rowconfigure(0, weight=1, minsize=0) #HelpAboutTitle
            self.grid_rowconfigure(1, weight=1, minsize=0) #GitHubButton

            #Create and Place Title
            self.HelpAboutTitle = customtkinter.CTkLabel(self, text='Click Below to Access About/Help Information', font=('Roboto', 19), anchor='w')
            self.HelpAboutTitle.grid(row=0, column=0, padx=15, pady=15)

            #Create and Place Button - Executes the OpenGitHub (self.OpenGitHub) function was pressed
            self.GitHubButton = customtkinter.CTkButton(self, text='GitHub Page', font=('Roboto', 21), corner_radius=10, command=self.OpenGitHub)
            self.GitHubButton.grid(row=1, column=0, sticky='nesw', padx=25, pady=(10, 25))

        #Handles any errors
        except Exception as e:

            logging.error(f'Error - self.AboutHelpPage - {e}')

            print(f'{e}')


    def OpenGitHub(self):

        try:

            '''
            
            OpenGitHub (self.OpenGitHub) function is responsible for opening the GitHub page for the user to read the About/Help Information

            Executed when the 'self.GitHubButton' is pressed in the AboutHelpPage window

            Utilitzes the webbrower library to open the GitHub URL using the users set default browser
            
            '''

            logging.info(f'Opening GitHub for About/Help - self.OpenGitHub')

            #GitHub URL
            url = "https://github.com/aaronnair12/WindowsFirewall-LogParser"

            #Open the URL - Uses the users set default brower
            webbrowser.open_new_tab(url)

        #Handles any errors
        except Exception as e:

            logging.error(f'Error - self.OpenGitHub - {e}')

            print(f'{e}')

    def GetAboutHelpWindowSize(self):

        try:

            '''
            
            GetAboutHelpWindowSize (self.GetWindowSize) function is responsible for creating the dimensions of the About/Help window

            The dimensions are determined based off the resolution/dimensions of the users screen
            
            '''

            screenWidth = self.winfo_screenwidth()
            screenHeight = self.winfo_screenheight()

            windowWidth = int((screenWidth * 0.25))
            windowHeight = int((screenHeight * 0.2))

            x = int((screenWidth - windowWidth) / 2) 
            y = int((screenHeight - windowHeight) / 2)


            return f'{windowWidth}x{windowHeight}+{x}+{y}'
        
        #Handles any errors
        except Exception as e:

            logging.error(f'Error - self.GetAboutHelpWindowSize - {e}')

            print(f'{e}')



def main():

    try:
 
        logging.info(f'Executing Script - Running Main Function')

        customtkinter.set_appearance_mode('dark') #system (Default), dark, light. 
        customtkinter.set_default_color_theme('dark-blue') #blue (default), dark-blue, green
        root = LogPars() 
        root.mainloop() #Run main (LogParse) class

    except Exception as e:

        logging.error(f'Error - main - {e}')

        print(f'{e}')


if __name__ == '__main__':

    main()


