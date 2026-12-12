from email_scanner import scan_email

samples = {
    "PHISHING urgent account": "Subject: Urgent: your account will be closed. Dear customer, we noticed unusual activity. Verify your account immediately or it will be suspended within 24 hours. Confirm your password here: http://paypal-account-verify.example-secure.xyz/login",
    "PHISHING prize": "Congratulations! You have won 1,000,000 dollars in our international lottery. To claim your prize, reply with your full name, bank account number and a copy of your ID today.",
    "SAFE work": "Hi team, I am attaching the agenda for Thursday's project meeting. Please review the budget numbers beforehand and send me any questions by Wednesday. Thanks, Rahul",
    "SAFE student": "Hi Priya, thanks for sending the notes from yesterday's lecture. I have attached my assignment draft. Could we meet on Thursday afternoon to go through it? Regards, Rahul",
    "SAFE order": "Your order 4521 has shipped and will arrive on Friday. You can track your package in your account on our website. Thank you for shopping with us.",
}

for name, text in samples.items():
    result = scan_email(text)
    print(name.ljust(26), result["risk_score"], result["risk_level"])
