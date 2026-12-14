# CyberShield AI

AI-powered phishing email, URL and QR code detector. A B.Sc. IT final-year
project, built for learning about defensive cybersecurity.

The app analyses submitted text and images only. It never opens links or
attachments, never sends emails, and never attacks anything.

## Features

- URL phishing scanner (machine learning, Random Forest)
- Email phishing scanner (machine learning, TF-IDF + Logistic Regression)
- QR code scanner: decodes a QR image in the browser, then checks the link
  inside it with the URL scanner (the link is never opened)
- Risk score from 0 to 100 with explanations: warning signs, suspicious words,
  and a separate score for every link inside an email
- Scan history saved per user (SQLite), with filter and delete
- Dashboard statistics and analytics charts
- Threat alerts built from the user's own scan history
- Downloadable CSV report
- Knowledge center with security tips
- User accounts: registration, login, logout, change password
- Dark and light themes, responsive layout

## Technology

- Frontend: HTML, CSS, JavaScript (QR decoding with the open-source jsQR library)
- Backend: Python 3.12, Flask
- Database: SQLite
- Machine learning: scikit-learn, pandas, numpy, joblib

## Project structure

    backend/    Flask app, database code, scanners, training scripts
    frontend/   HTML pages, css/app.css, js/app.js
    models/     trained models and their metrics
    dataset/    training data (not included, see below)

## How to run (Windows, PowerShell)

1. Create and activate a virtual environment (Python 3.12):

        py -3.12 -m venv .venv312
        .venv312\Scripts\Activate.ps1

2. Install the packages:

        python -m pip install -r requirements.txt

3. Start the app:

        python backend\app.py

4. Open http://127.0.0.1:5000 in a browser, create an account, and log in.

The first run creates the database (backend/phishguard.db) and a random secret
key (backend/.secret_key). You can set your own with the SECRET_KEY environment
variable.

## Training the models (optional, the trained models are included)

Download the datasets from Kaggle (they are not included):

- "Phishing Site URLs" (phishing_site_urls.csv), put it in dataset/
- "Phishing Email Dataset" (phishing_email.csv), put it in dataset/emails/

Then run:

    python backend\train_url_model.py dataset\phishing_site_urls.csv
    python backend\train_email_model.py dataset\emails\phishing_email.csv

## Model results

Measured on a 20 percent test split that the models never saw during training.
Duplicate rows were removed before splitting to avoid data leakage.

| Model | Accuracy | Precision | Recall | F1 |
|---|---|---|---|---|
| URL (Random Forest) | 89.7% | 74.4% | 83.1% | 78.5% |
| Email (TF-IDF + Logistic Regression) | 98.7% | 98.6% | 99.0% | 98.8% |

The exact values are stored in models/url_metrics.json and
models/email_metrics.json.

## How scoring works

- URL scanner: 28 numbers are taken from the text of the URL (length, dots,
  digits, suspicious words, IP address, domain ending and so on). The Random
  Forest turns them into a probability. The score is that probability times 100.
- Email scanner: the model scores the wording of the email. A few simple,
  readable rules then check the model. They can lower a High score to Medium
  when there is no supporting evidence, or raise a Low score to Medium when
  there is a lot of evidence. The result always says when this happened.
- QR scanner: the QR code is decoded, and the link inside goes through the
  URL scanner. Codes that hold plain text are shown but not scored.
- Levels: Low below 35, Medium 35 to 64, High 65 or more.

## Limitations

- Scores are estimates, not proof. A low score does not guarantee safety.
- The test figures come from public datasets. Real-world accuracy is likely
  lower, especially against new attack styles. The URL data is from 2020.
- The email dataset mixes several collections and labels spam and marketing
  mail as phishing, so ordinary commercial emails can be scored too high.
  This is why the rule checks were added.
- Very short or casual messages are less reliable.
- The models read text only. They do not check whether a website is online,
  who owns a domain, or what an attachment contains.
- The QR scanner cannot tell if a fake QR sticker was placed over a real one.
- Threat alerts come from the user's own scans. They are not a live threat feed.

## Security notes

- Passwords are stored as salted hashes.
- Protected pages and APIs require login. Users can only see their own scans.
- Only a 200-character preview of each email is stored, not the whole message.
- This is a development setup (Flask debug server, no HTTPS, no login rate
  limiting). It should not be exposed to the internet as it is.

## Ethics

For defensive and educational use only. Do not use it to send phishing
messages or to attack websites.
