# abap-crypt-tool

> Γενικό εργαλείο ABAP για κρυπτογράφηση και αποκρυπτογράφηση κειμένου (κωδικοί, κλειδιά API κ.λπ.) με AES μέσω του `CL_SEC_SXML_WRITER`. Βγάζει το κρυπτογραφημένο σε Base64 και το κλειδί σε HEX.

## Overview

`ZANCFR_CRYPT` is a small report for encrypting and decrypting short texts (passwords, API keys, etc.) with the SAP standard class `CL_SEC_SXML_WRITER`.

- **Encrypt**: enter the text; leave the key empty to generate a new one with `generate_key`. The output is the ciphertext (Base64) and the key (HEX).
- **Decrypt**: enter the ciphertext (Base64) and the key (HEX). The output is the original text.

The algorithm is entered on the selection screen (default: AES-128 ECB, `http://www.portaldasfinancas.gov.pt/SAFT#aes128-ecb`).

## Contents

| Object | Type | Description |
|---|---|---|
| `ZANCFR_CRYPT` | Report | Encrypt / decrypt text with AES (`src/zancfr_crypt.prog.abap`) |

## Flow

**Encrypt (`ENCRYPT_TEXT`)**
1. Key: the HEX key entered, or a new one from `cl_sec_sxml_writer=>generate_key`.
2. Text → bytes in UTF-8 (`cl_bcs_convert=>string_to_xstring`, codepage 4110).
3. `cl_sec_sxml_writer=>encrypt`.
4. Ciphertext → Base64 (`cl_http_utility=>encode_x_base64`), key → HEX.

**Decrypt (`DECRYPT_TEXT`)**
1. HEX key → xstring (`HEX_TO_XSTRING`).
2. Base64 → bytes (`cl_http_utility=>decode_x_base64`).
3. `cl_sec_sxml_writer=>decrypt`.
4. Remove the block padding (`REMOVE_PADDING`: PKCS7 or trailing zeros).
5. Bytes → text in UTF-8 (`cl_bcs_convert=>xstring_to_string`).

## Usage

Run `ZANCFR_CRYPT` in SE38:

| Field | Encrypt | Decrypt |
|---|---|---|
| Action | Κρυπτογράφηση | Αποκρυπτογράφηση |
| Algorithm | default | the same as in encryption |
| Text | plain text | ciphertext (Base64) |
| Key (HEX) | empty = new key | the key from encryption |

Same logic for use in your own code:

```abap
DATA(lv_key_x) = cl_sec_sxml_writer=>generate_key( algorithm = lv_alg ).

cl_sec_sxml_writer=>encrypt( EXPORTING plaintext  = lv_text_x
                                       key        = lv_key_x
                                       algorithm  = lv_alg
                             IMPORTING ciphertext = lv_cipher_x ).

lv_cipher = cl_http_utility=>encode_x_base64( lv_cipher_x ).
```

## Text symbols

The texts are written in the code as `'text'(nnn)`. After uploading, create them with *Goto → Text Elements → Text Symbols → Compare*.

| No. | Text |
|---|---|
| B01 | Ενέργεια |
| B02 | Δεδομένα |
| 001 | Για αποκρυπτογράφηση δώσε το κλειδί (HEX) |
| 002 | Λάθος στην κρυπτογράφηση: |
| 003 | ΚΡΥΠΤΟΓΡΑΦΗΣΗ |
| 004 | Κρυπτογραφημένο (Base64): |
| 005 | ΝΕΟ κλειδί (HEX) - κράτα το, χωρίς αυτό δεν γίνεται αποκρυπτογράφηση: |
| 006 | Κλειδί (HEX): |
| 007 | Το κρυπτογραφημένο δεν είναι έγκυρο Base64. |
| 008 | Λάθος στην αποκρυπτογράφηση (λάθος κλειδί;): |
| 009 | ΑΠΟΚΡΥΠΤΟΓΡΑΦΗΣΗ |
| 010 | Αρχικό κείμενο: |
| 011 | Το κλειδί πρέπει να είναι σε HEX (0-9, A-F), ζυγός αριθμός χαρακτήρων. |
| 012 | Λάθος στη δημιουργία κλειδιού (αλγόριθμος;): |
| 013 | Δεν δημιουργήθηκε κλειδί - έλεγξε τον αλγόριθμο. |

**Selection texts** (*Goto → Text Elements → Selection Texts*):

| Parameter | Text |
|---|---|
| P_ENC | Κρυπτογράφηση |
| P_DEC | Αποκρυπτογράφηση |
| P_ALG | Αλγόριθμος |
| P_TEXT | Κείμενο / Κρυπτογραφημένο |
| P_KEY | Κλειδί (HEX) |

## Dependencies

SAP standard only: `CL_SEC_SXML_WRITER`, `CL_BCS_CONVERT`, `CL_HTTP_UTILITY`. No Z objects, tables or message classes.

## Setup

None. No SM59, STRUST or parameters needed.

## Notes / limitations

- Text and ciphertext fields are `CHAR255`. The ciphertext is Base64 (about 4/3 of the padded length), so the plain text can be roughly up to 175 bytes.
- The program never stores the key. Keep it somewhere safe; without it the text cannot be decrypted.
- Wrong key or ciphertext gives an error message, not a dump (`TRY ... CATCH cx_root`).

## Known issues / To improve

- [ ] **ECB mode**: the default algorithm is AES-128 **ECB**; the same text with the same key always gives the same ciphertext. It is fine for short secrets, but a mode with an IV (e.g. CBC/GCM) is stronger if the class supports it on the system.
- [ ] **Output on screen**: the key and the plain text are written to the list, so they can end up in the spool if the list is printed or run in background.
- [ ] **Base64 check**: `decode_x_base64` may return bytes for invalid input instead of an empty value, so the "not valid Base64" check catches only some cases; the decrypt error then catches the rest.
- [ ] **Padding**: `REMOVE_PADDING` also strips trailing bytes `0x00`–`0x10` that might be part of the text itself (only control characters, not normal text).

## Compatibility

SAP ECC 6.0 EHP7, SAP_BASIS 7.40.

## Credentials

The repository contains no keys or passwords. The program generates keys at runtime and does not store them.

## Author

Dimitris Kyriakou – SAP ABAP Developer
