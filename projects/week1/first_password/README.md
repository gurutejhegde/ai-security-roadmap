# Password Auditor

**Day 2 — Python Revision: File Operations & Error Handling**

## What It Does

Analyzes password strength by checking:
- Length (8+ characters)
- Uppercase letters
- Lowercase letters
- Numbers
- Special characters

Scores 0-5 and rates: Weak / Medium / Strong

## Usage

```bash
python password_checker_app.py
```

Input a password. Get instant feedback.

## Features

✓ Length validation  
✓ Character type checking  
✓ Weak password detection  
✓ Error handling (empty input)  
✓ Clear scoring system  

## Python Concepts Used

- `try-except` error handling
- String methods (`isupper()`, `isdigit()`, etc.)
- Loops and conditionals
- Functions with return values
- `string.punctuation` module

## Test Results

### Test 1: Strong Password
Input: `MyPass@123`
Output: Score 5/5, Strong ✓

### Test 2: Medium Password
Input: `Password123`
Output: Score 4/5, Medium ✓

### Test 3: Weak Password
Input: `abc`
Output: Score 1/5, Weak ✓

### Test 4: Common Weak Password
Input: `password123`
Output: Score 0/5, Weak ✓

### Test 5: Empty Input
Input: (nothing)
Output: Error caught, message shown ✓

## What I Learned

- How to validate user input safely
- Using try-except for error handling
- Breaking logic into functions
- Checking character types in strings
- Building a scoring system

## Next Steps

Day 3: File integrity checker (SHA256 hashing)