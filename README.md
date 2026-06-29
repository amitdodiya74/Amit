import os
import imaplib
import email
import hashlib
import requests

# --- Configuration ---
EMAIL_USER = "your_email@example.com"
EMAIL_PASS = "your_app_password"
IMAP_SERVER = "://gmail.com"
VIRUSTOTAL_API_KEY = "your_virustotal_api_key"
DOWNLOAD_FOLDER = "./temp_attachments"

def get_file_hash(file_path):
    """Calculates SHA-256 hash of a file."""
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()

def check_virustotal(file_hash):
    """Checks file hash against VirusTotal."""
    url = f"https://virustotal.com{file_hash}"
    headers = {"x-apikey": VIRUSTOTAL_API_KEY}
    response = requests.get(url, headers=headers)
    
    if response.status_code == 200:
        data = response.json()
        stats = data['data']['attributes']['last_analysis_stats']
        malicious = stats.get('malicious', 0)
        return f"Malicious detections: {malicious}"
    elif response.status_code == 404:
        return "Hash not found in VirusTotal database (File may be safe or newly created)."
    else:
        return "Error connecting to VirusTotal API"

def scan_attachments():
    """Connects to email, downloads attachments, and scans them."""
    if not os.path.exists(DOWNLOAD_FOLDER):
        os.makedirs(DOWNLOAD_FOLDER)

    # Connect to the email server
    mail = imaplib.IMAP4_SSL(IMAP_SERVER)
    mail.login(EMAIL_USER, EMAIL_PASS)
    mail.select("inbox")

    # Search for unread emails
    status, messages = mail.search(None, '(UNSEEN)')
    email_ids = messages[0].split()

    for e_id in email_ids:
        res, msg_data = mail.fetch(e_id, "(RFC822)")
        for response_part in msg_data:
            if isinstance(response_part, tuple):
                msg = email.message_from_bytes(response_part[1])
                
                for part in msg.walk():
                    if part.get_content_maintype() == 'multipart':
                        continue
                    if part.get('Content-Disposition') is None:
                        continue

                    filename = part.get_filename()
                    if filename:
                        filepath = os.path.join(DOWNLOAD_FOLDER, filename)
                        
                        # Save attachment
                        with open(filepath, 'wb') as f:
                            f.write(part.get_payload(decode=True))
                        print(f"[*] Downloaded: {filename}")

                        # Scan the attachment
                        file_hash = get_file_hash(filepath)
                        scan_result = check_virustotal(file_hash)
                        print(f"[+] Scan result for {filename} (Hash: {file_hash[:10]}...): {scan_result}")
                        
                        # Optional: Add logic here to delete email or quarantine if scan_result indicates malice

    mail.close()
    mail.logout()

if __name__ == "__main__":
    scan_attachments()
    
