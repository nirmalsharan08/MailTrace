import re


def mask_email(email: str) -> str:
    """Mask local part of an email."""
    if "@" not in email:
        return email
    local, domain = email.split("@", 1)
    if len(local) <= 2:
        return f"**@{domain}"
    return f"{local[0]}***{local[-1]}@{domain}"

def mask_pii(text: str) -> str:
    """Simple regex based masking for PII."""
    # Email
    text = re.sub(r'[\w\.-]+@[\w\.-]+\.\w+', lambda m: mask_email(m.group(0)), text)
    # Phone numbers
    text = re.sub(r'\+?\d[\d\s-]{7,}\d', '***-***-****', text)
    return text
