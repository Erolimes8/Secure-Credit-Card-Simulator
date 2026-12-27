#attributes = data memebers, fields,
#behaviours = methods
import hashlib
import secrets
import hmac
from decimal import Decimal, InvalidOperation


class CreditCard:

    def __init__(self, name, account_id, pin, limit=8000, bank="Python Bank"):
        self.name = name
        self.account_id = account_id
        self.bank = bank
        self.balance = Decimal("0.00")
        self.limit = Decimal(str(limit))

        # Generate a random salt and securely hash the PIN
        self.salt = secrets.token_bytes(16)
        self.pin_hash = self.hash_pin(pin)

        self.failed_attempts = 0
        self.max_attempts = 3
        self.locked = False
        self.authenticated = False

    def hash_pin(self, pin):
        return hashlib.pbkdf2_hmac(
            "sha256",
            pin.encode(),
            self.salt,
            100000
        )

    def authenticate(self, pin):

        if self.locked:
            print("Account Locked: Contact support.")
            return False

        entered_hash = self.hash_pin(pin)

        if hmac.compare_digest(entered_hash, self.pin_hash):
            self.authenticated = True
            self.failed_attempts = 0
            print("Authentication Successful.")
            return True

        self.failed_attempts += 1
        remaining = self.max_attempts - self.failed_attempts

        print("Incorrect PIN.")

        if remaining == 0:
            self.locked = True
            print("Account locked after repeated failed attempts.")
        else:
            print(f"Attempts remaining: {remaining}")

        return False

    def charge(self, amount):

        if not self.authenticated:
            print("Access Denied: Please authenticate first.")
            return

        try:
            amount = Decimal(str(amount))

            if not amount.is_finite() or amount <= 0:
                print("Invalid transaction amount.")
                return

        except (InvalidOperation, ValueError):
            print("Invalid transaction amount.")
            return

        if self.balance + amount > self.limit:
            print("Charge Denied: Credit limit exceeded.")
            return

        self.balance += amount
        print("Transaction Successful.")

    def pay(self, amount):

        if not self.authenticated:
            print("Access Denied: Please authenticate first.")
            return

        try:
            amount = Decimal(str(amount))

            if not amount.is_finite() or amount <= 0:
                print("Invalid payment amount.")
                return

        except (InvalidOperation, ValueError):
            print("Invalid payment amount.")
            return

        if amount > self.balance:
            print("Payment Denied: Insufficient outstanding balance.")
            return

        self.balance -= amount
        print("Payment Successful.")

    def __str__(self):
        return (
            f"Name: {self.name}\n"
            f"Account: XXXX{self.account_id[-4:]}\n"
            f"Bank: {self.bank}\n"
            f"Balance: {self.balance:.2f}"
        )


# DEMONSTRATION

card = CreditCard(
    "Demo User",
    "1234567890",
    "2468"
)

print(card)

card.authenticate("2468")

card.charge(5000)
card.charge(2000)

card.pay(1500)

print("\nACCOUNT STATEMENT")
print(card)
