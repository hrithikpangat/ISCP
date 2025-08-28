import sys
import pandas as pd
import json
import re


def mask_phone(phone):
    """Mask a 10-digit phone number."""
    return phone[:2] + "XXXXXX" + phone[-2:]

def mask_aadhar(aadhar):
    """Mask a 12-digit Aadhaar number."""
    return aadhar[:4] + " XXXX XXXX " + aadhar[-4:]

def mask_passport(passport):
    """Mask passport number (example: P1234567)."""
    return passport[0] + "XXXXXXX"

def mask_upi(upi):
    """Mask UPI ID: mask username part, keep bank handle."""
    parts = upi.split('@')
    if len(parts) == 2:
        
        return parts[0][:2] + "XXXX@" + parts[1]
    return "XXXXXX"

def mask_name(name):
    """Mask full name (first + last, each part masked)."""
    parts = name.split()
    masked_parts = []
    for p in parts:
        if len(p) > 1:
            masked_parts.append(p[0] + "XXX")
        else:
            masked_parts.append(p)
    return " ".join(masked_parts)

def mask_email(email):
    """Mask email address."""
    try:
        local, domain = email.split('@')
        return local[:2] + "XXX@" + domain
    except:
        return "XXX@XXX"

def mask_ip(ip):
    """Mask IP address (all octets)."""
    return "XXX.XXX.XXX.XXX"

def mask_address(address):
    """Generic address masking."""
    return "[REDACTED_ADDRESS]"

def mask_device_id(device_id):
    return "[REDACTED_DEVICE_ID]"



def detect_and_redact(record):
    """
    Check for PII in record and redact it.
    Returns: (redacted_json_str, is_pii_bool)
    """
    is_pii = False
    redacted_record = {}

    
    try:
        data = json.loads(record)
    except:
        return record, False

    combinatorial_flags = {
        "name": False,
        "email": False,
        "address": False,
        "ip_address": False,
        "device_id": False,
    }

   
    for key, value in data.items():
        if not isinstance(value, str):
            redacted_record[key] = value
            continue

        if re.fullmatch(r"\d{10}", value):  
            redacted_record[key] = mask_phone(value)
            is_pii = True
        elif re.fullmatch(r"\d{12}", value):  
            redacted_record[key] = mask_aadhar(value)
            is_pii = True
        elif re.fullmatch(r"[A-Z][0-9]{7}", value):  
            redacted_record[key] = mask_passport(value)
            is_pii = True
        elif key == "upi_id" and re.fullmatch(r"[^@\s]+@[^@\s]+", value):  
            redacted_record[key] = mask_upi(value)
            is_pii = True

        elif key == "name" and len(value.split()) >= 2:
            redacted_record[key] = mask_name(value)
            combinatorial_flags["name"] = True
        elif key == "email" and re.fullmatch(r"[^@]+@[^@]+\.[^@]+", value):
            redacted_record[key] = mask_email(value)
            combinatorial_flags["email"] = True
        elif key == "address" and len(value.strip()) > 0:
            redacted_record[key] = mask_address(value)
            combinatorial_flags["address"] = True
        elif key == "ip_address" and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", value):
            redacted_record[key] = mask_ip(value)
            combinatorial_flags["ip_address"] = True
        elif key == "device_id" and len(value.strip()) > 0:
            redacted_record[key] = mask_device_id(value)
            combinatorial_flags["device_id"] = True
        else:
            redacted_record[key] = value

    # Now, enforce combinatorial PII rule
    combinatorial_count = sum(combinatorial_flags.values())
    if combinatorial_count >= 2:
        is_pii = True
    else:
        for comb_key in ["name", "email", "address", "ip_address", "device_id"]:
            if combinatorial_flags[comb_key] and not is_pii:
                redacted_record[comb_key] = data.get(comb_key, redacted_record.get(comb_key, ""))

    return json.dumps(redacted_record), is_pii


def main():
    if len(sys.argv) != 2:
        print("Usage: python3 detector_full_candidate_name.py input.csv")
        sys.exit(1)

    input_file = sys.argv[1]
    output_file = "redacted_output_candidate_full_name.csv"

    df = pd.read_csv(input_file)

    df.columns = [c.strip().lower().replace(" ", "_") for c in df.columns]
    if "record_id" not in df.columns or "data_json" not in df.columns:
        print(" CSV must have columns 'record_id' and 'Data_json'")
        print("Found columns:", df.columns.tolist())
        sys.exit(1)

    redacted_data = []
    pii_flags = []
    for _, row in df.iterrows():
        data_json = row["data_json"]
        redacted_json, is_pii = detect_and_redact(data_json)
        redacted_data.append(redacted_json)
        pii_flags.append(is_pii)

    df["redacted_data_json"] = redacted_data
    df["is_pii"] = pii_flags
    df[["record_id", "redacted_data_json", "is_pii"]].to_csv(output_file, index=False)
    print(f" Output written to {output_file}")

if __name__ == "__main__":
    main()
