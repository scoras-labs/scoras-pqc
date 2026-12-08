import smtplib

import requests


# A literal where a function takes the password.
def notify(message):
    with smtplib.SMTP("smtp.example.com", 587) as smtp:
        smtp.login("reports", "k7Qm2xWp9LrT")
        smtp.sendmail("reports@example.com", ["ops@example.com"], message)


def orders():
    return requests.get("https://partner.example.com/orders", auth=("reports", "Vb6Nf4Hd3Js5"), timeout=30)
