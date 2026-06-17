#!/usr/bin/env python3
import sys

def main():
    try:
        from ui.terminal import main_menu
        main_menu()
    except KeyboardInterrupt:
        print("\n\n[!] SecurePass AI Auditor terminated by user. Stay secure!")
        sys.exit(0)
    except ImportError as e:
        print(f"\n[!] Error importing modules: {e}")
        print("Please ensure dependencies are installed via: pip install -r requirements.txt")
        sys.exit(1)

if __name__ == "__main__":
    main()
