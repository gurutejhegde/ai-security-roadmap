import os

# Project Directories
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")

# File Paths
COMMON_PASSWORDS_PATH = os.path.join(DATA_DIR, "common_passwords.txt")
WORDS_PATH = os.path.join(DATA_DIR, "words.txt")

# Privacy Settings
PRIVACY_MODE = True
OFFLINE_MODE = False  # Set to True to completely disable Have I Been Pwned API calls

# HIBP API Settings
HIBP_API_URL = "https://api.pwnedpasswords.com/range/"
HIBP_TIMEOUT_SECONDS = 3.0
