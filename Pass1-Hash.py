import hashlib
import itertools
import string
from concurrent.futures import ThreadPoolExecutor
from tqdm import tqdm
from typing import Optional

hash_name = [
    'md5',
    'sha1',
    'sha224',
    'sha256',
    'sha384',
    'sha3_224',
    'sha3_256',
    'sha3_384',
    'sha3_512',
    'sha512'
]

def generate_passwords(min_length, max_length, characters):
    for length in range(min_length, max_length + 1):
        for pwd in itertools.product(characters, repeat=length):
            yield ''.join(pwd)

def check_hash(hash_fn, password, target_hash):
    try:
        return hash_fn(password.encode()).hexdigest() == target_hash
    except Exception:
        return False

def crack_hash(target_hash, wordlist=None, hash_type='md5', min_length=0, max_length=0, characters=string.ascii_letters + string.digits, max_workers=4):
    hash_fn = getattr(hashlib, hash_type, None)
    if hash_fn is None or hash_type not in hash_name:
        raise ValueError(f'[!] Invalid hash type: {hash_type} supported are {hash_name}')
    
    if wordlist:
        try:
            with open(wordlist, 'r', errors='ignore') as f:
                lines = [ln.rstrip('\n') for ln in f]
        except FileNotFoundError:
            print(f"[!] Wordlist file not found: {wordlist}")
            return None

        total_lines = len(lines)
        print(f"[*] Cracking hash {target_hash} using {hash_type} with a list of {total_lines} passwords.")

        with ThreadPoolExecutor(max_workers=max_workers or 4) as executor:
            futures = {executor.submit(check_hash, hash_fn, line.strip(), target_hash): line for line in lines}
            for future in tqdm(futures, total=total_lines, desc="Cracking hash"):
                try:
                    if future.result():
                        return futures[future].strip()
                except Exception:
                    continue
    elif min_length > 0 and max_length > 0:
        total_combinations = sum(len(characters) ** length for length in range(min_length, max_length + 1))
        print(f'[*] Cracking hash {target_hash} using {hash_type} with generated passwords of lengths from {min_length} to {max_length}. Total combinations: {total_combinations}.')

        with ThreadPoolExecutor(max_workers=max_workers or 4) as executor:
            with tqdm(total=total_combinations, desc='Generating and cracking hash') as pbar:
                for pwd in generate_passwords(min_length, max_length, characters):
                    future = executor.submit(check_hash, hash_fn, pwd, target_hash)
                    pbar.update(1)
                    try:
                        if future.result():
                            return pwd
                    except Exception:
                        continue
    else:
        print("[!] No valid cracking method selected (provide wordlist or valid min/max lengths).")
    return None           

def ask(prompt: str, default: Optional[str] = None) -> str:
    raw = input(f"{prompt}" + (f" (default: {default})" if default is not None else "") + ": ").strip()
    return raw if raw != "" else (default if default is not None else "")

if __name__ == '__main__':
    print("Interactive hash cracker — provide inputs one by one.")
    target = ask("Enter target hash (hex)", default=None).lower()
    if not target:
        print("[!] No hash provided. Exiting.")
        raise SystemExit(1)

    # wordlist or brute-force?
    use_wordlist = ask("Use a wordlist? (y/N)", default="N").lower().startswith('y')
    wordlist = None
    if use_wordlist:
        wordlist = ask("Path to wordlist file (enter full path)", default=None)
        if wordlist == "":
            wordlist = None

    # hash type
    print("\nSupported hash types:", ', '.join(sorted(hash_name)))
    hash_type = ask("Enter hash type", default="md5").lower()
    if hash_type not in hash_name:
        print(f"[!] Unsupported hash type '{hash_type}'. Exiting.")
        raise SystemExit(1)

    # if not using wordlist, ask lengths
    min_length = 0
    max_length = 0
    if not wordlist:
        def ask_int(prompt, default):
            while True:
                raw = ask(prompt, default=str(default) if default is not None else None)
                if raw == "":
                    return default
                try:
                    val = int(raw)
                    return val
                except ValueError:
                    print("[!] Please enter a valid integer.")
        min_length = ask_int("Minimum length (enter 0 to skip brute-force)", 0)
        if min_length > 0:
            max_length = ask_int("Maximum length", min_length)
            if max_length < min_length:
                print("[!] max_length must be >= min_length. Exiting.")
                raise SystemExit(1)

    # characters (for generation)
    default_chars = string.ascii_letters + string.digits
    chars_input = ask("Characters to use for generation (press Enter for default a-zA-Z0-9)", default=None)
    characters = chars_input if chars_input else default_chars

    # max workers
    def ask_workers(default: int = 4):
        while True:
            raw = ask("Max worker threads (default 4)", default=str(default))
            try:
                return int(raw)
            except ValueError:
                print("[!] Enter a valid integer.")
    max_workers = ask_workers(4)

    # run cracker
    cracked_password = crack_hash(target, wordlist, hash_type, min_length, max_length, characters, max_workers)

    if cracked_password:
         print(f"[+] Found password: {cracked_password}")
    else:
        print("[!] Password not found.")
