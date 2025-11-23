# Wordlists Directory

Place your password wordlists in this directory.

## Recommended Wordlists

1. **rockyou.txt** - Common passwords (download from: https://github.com/brannondorsey/naive-hashcat/releases/download/data/rockyou.txt)
2. **common_passwords.txt** - Common passwords list
3. **custom_wordlist.txt** - Your custom wordlist

## Wordlist Format

Wordlists should be plain text files with one password per line:

```
password123
admin
12345678
password
...
```

## Configuration

Configure wordlists in `server_config.yaml`:

```yaml
cracking:
  wordlists:
    - name: "rockyou"
      path: "./wordlists/rockyou.txt"
      enabled: true
      priority: 1
    - name: "common_passwords"
      path: "./wordlists/common_passwords.txt"
      enabled: true
      priority: 2
```

## Notes

- Wordlists are tried in priority order
- Larger wordlists take longer to process
- Consider using rules files with hashcat for better results



