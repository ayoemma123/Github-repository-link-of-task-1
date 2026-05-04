import re
import math

# Common/leaked passwords blacklist
COMMON_PASSWORDS = [
    'password', '123456', 'qwerty', 'letmein', 'admin',
    'welcome', 'monkey', 'dragon', 'master', 'abc123',
    'iloveyou', 'sunshine', 'shadow', 'superman', 'michael'
]


def calculate_entropy(password):
    """Calculate password entropy in bits based on character pool size."""
    pool = 0
    if re.search(r'[a-z]', password):
        pool += 26
    if re.search(r'[A-Z]', password):
        pool += 26
    if re.search(r'[0-9]', password):
        pool += 10
    if re.search(r'[^a-zA-Z0-9]', password):
        pool += 32
    if pool == 0:
        return 0
    return round(len(password) * math.log2(pool))


def check_password(password):
    """
    Evaluate password strength based on DecodeLabs Project 1 criteria.
    Returns a dictionary with score, strength label, checks, and tips.
    """

    # --- Run all checks (Pythonic approach using any()) ---
    checks = {
        'length_8':  len(password) >= 8,
        'length_12': len(password) >= 12,
        'uppercase': any(char.isupper() for char in password),
        'lowercase': any(char.islower() for char in password),
        'digit':     any(char.isdigit() for char in password),
        'symbol':    any(not char.isalnum() for char in password),
    }

    is_common = password.lower() in COMMON_PASSWORDS

    # --- Calculate score (max 5) ---
    score = 0
    if checks['length_8']:  score += 1
    if checks['uppercase']: score += 1
    if checks['digit']:     score += 1
    if checks['symbol']:    score += 1
    if checks['length_12']: score += 1
    if is_common:
        score = max(0, score - 2)  # Penalise known leaked passwords

    # --- Determine strength label ---
    if is_common:
        strength = 'COMPROMISED'
    elif score <= 1:
        strength = 'WEAK'
    elif score == 2:
        strength = 'LOW'
    elif score == 3:
        strength = 'MEDIUM'
    elif score == 4:
        strength = 'STRONG'
    else:
        strength = 'FORTRESS'

    # --- Build improvement tips ---
    tips = []
    if not checks['length_8']:  tips.append('Use at least 8 characters.')
    if not checks['uppercase']: tips.append('Add an uppercase letter (A-Z).')
    if not checks['digit']:     tips.append('Include a number (0-9).')
    if not checks['symbol']:    tips.append('Add a symbol e.g. !@#$%.')
    if not checks['length_12']: tips.append('Extend to 12+ characters for stronger entropy.')
    if is_common:               tips.append('Avoid common or leaked passwords entirely.')

    return {
        'strength':  strength,
        'score':     score,
        'length':    len(password),
        'entropy':   calculate_entropy(password),
        'checks':    checks,
        'tips':      tips,
        'is_common': is_common,
    }


def display_result(password, result):
    """Print a formatted report for the password analysis."""
    print("\n" + "=" * 45)
    print("  DECODELABS — Password Strength Checker")
    print("=" * 45)
    print(f"  Password : {'*' * len(password)}")
    print(f"  Length   : {result['length']} characters")
    print(f"  Entropy  : {result['entropy']} bits")
    print(f"  Score    : {result['score']}/5")
    print(f"  Strength : {result['strength']}")
    print("-" * 45)

    checks = result['checks']
    print("  CHECKS:")
    print(f"  [{'OK' if checks['length_8']  else '--'}]  8+ characters")
    print(f"  [{'OK' if checks['length_12'] else '--'}]  12+ characters")
    print(f"  [{'OK' if checks['uppercase'] else '--'}]  Uppercase letter")
    print(f"  [{'OK' if checks['lowercase'] else '--'}]  Lowercase letter")
    print(f"  [{'OK' if checks['digit']     else '--'}]  Number (0-9)")
    print(f"  [{'OK' if checks['symbol']    else '--'}]  Symbol (!@#...)")

    if result['tips']:
        print("-" * 45)
        print("  TIPS:")
        for tip in result['tips']:
            print(f"  > {tip}")

    print("=" * 45 + "\n")


def main():
    print("\nWelcome to the DecodeLabs Password Strength Checker")
    print("Type 'quit' to exit.\n")

    while True:
        password = input("Enter a password to analyse: ")
        if password.lower() == 'quit':
            print("Exiting. Stay secure!")
            break
        if not password:
            print("Please enter a password.\n")
            continue

        result = check_password(password)
        display_result(password, result)


if __name__ == "__main__":
    main()
