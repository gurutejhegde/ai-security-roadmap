# Password Audit Tool
# Day 2 - Python Revision: File Operations & Error Handling


import string


def analyze_password(password):
    """
    Checks password rules and returns score + issues
    """

    score = 0
    issues = []

    # Length check
    if len(password) >= 8:
        score += 1
    else:
        issues.append("Password should be at least 8 characters long")


    # Count uppercase characters
    uppercase_count = 0
    for char in password:
        if char.isupper():
            uppercase_count += 1

    if uppercase_count > 0:
        score += 1
    else:
        issues.append("Add at least one uppercase letter")


    # Count lowercase characters
    lowercase_count = 0
    for char in password:
        if char.islower():
            lowercase_count += 1

    if lowercase_count > 0:
        score += 1
    else:
        issues.append("Add at least one lowercase letter")


    # Count numbers
    number_count = 0
    for char in password:
        if char.isdigit():
            number_count += 1

    if number_count > 0:
        score += 1
    else:
        issues.append("Add at least one number")


    # Special characters
    special_count = 0

    for char in password:
        if char in string.punctuation:
            special_count += 1

    if special_count > 0:
        score += 1
    else:
        issues.append("Add at least one special character")


    # Weak password check
    weak_passwords = [
        "password",
        "password123",
        "123456",
        "qwerty",
        "admin"
    ]


    if password.lower() in weak_passwords:
        score = 0
        issues.append("Password is a commonly used weak password")


    return score, issues



def password_strength(score):

    if score <= 2:
        return "Weak"

    elif score <= 4:
        return "Medium"

    else:
        return "Strong"



def main():

    try:

        password = input("Enter your password: ")

        if len(password) == 0:
            raise ValueError("Password cannot be empty")


        score, issues = analyze_password(password)

        strength = password_strength(score)


        print("\n------ Password Audit Report ------")

        print("Score:", score, "/ 5")

        print("Strength:", strength)


        if issues:

            print("\nIssues Found:")

            for issue in issues:
                print("-", issue)

        else:

            print("\nNo issues found. Password looks good!")


    except ValueError as error:

        print("Error:", error)


    except Exception as error:

        print("Unexpected error:", error)



# Program starts here
if __name__ == "__main__":
    main()