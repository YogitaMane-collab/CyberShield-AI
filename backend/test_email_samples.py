from email_scanner import scan_email

samples = {
    "PHISHING urgent account": "Subject: Urgent: your account will be closed. Dear customer, we noticed unusual activity. Verify your account immediately or it will be suspended within 24 hours. Confirm your password here: http://paypal-account-verify.example-secure.xyz/login",
    "PHISHING prize": "Congratulations! You have won 1,000,000 dollars in our international lottery. To claim your prize, reply with your full name, bank account number and a copy of your ID today.",
    "PHISHING parcel fee": "Your parcel could not be delivered because of an unpaid customs fee of 1.99 dollars. Pay now to avoid the package being returned. Pay here: http://track-parcel-fee.example-delivery.top/pay and enter your card details. This link expires today.",
    "PHISHING bank locked": "Security alert: your bank account has been locked after unusual activity. Verify your identity within 24 hours or your account will be permanently closed. Confirm your username, password and card number at http://secure-bank-verify.example-login.xyz/confirm",
    "SAFE work": "Hi team, I am attaching the agenda for Thursday's project meeting. Please review the budget numbers beforehand and send me any questions by Wednesday. Thanks, Rahul",
    "SAFE student": "Hi Priya, thanks for sending the notes from yesterday's lecture. I have attached my assignment draft. Could we meet on Thursday afternoon to go through it? Regards, Rahul",
    "SAFE order": "Your order 4521 has shipped and will arrive on Friday. You can track your package in your account on our website. Thank you for shopping with us.",
    "SAFE library": "Reminder: the college library will be closed on Saturday for maintenance. Please return any borrowed books before Friday evening. Thank you for your cooperation.",
    "SAFE gym summary": "Hi Anita, here is your monthly summary from the gym. You visited twelve times this month, which is two more than last month. Keep it up and see you at the next class.",
}

print("EMAIL".ljust(26), "MODEL", "FINAL", "LEVEL")
for name, text in samples.items():
    result = scan_email(text)
    print(name.ljust(26), str(result["model_score"]).ljust(5), str(result["risk_score"]).ljust(5), result["risk_level"])
