
# Simple Login System - Insecure Version

# Hardcoded credentials
username = "admin"
password = "admin123"

print("===== LOGIN SYSTEM =====")

# Get user input
user_input = input("Enter username: ")
pass_input = input("Enter password: ")

# Check login credentials
if user_input == username and pass_input == password:
    print("Login Successful!")
else:
    print("Invalid Username or Password")
