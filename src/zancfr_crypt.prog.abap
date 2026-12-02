*&---------------------------------------------------------------------*
*& Report ZANCFR_CRYPT
*&---------------------------------------------------------------------*
* Δημιουργός : Dimitris Kyriakou (SAP ABAP Developer)
* Ημερομηνία : 02.12.2026
* Περιγραφή  : Γενικό εργαλείο κρυπτογράφησης / αποκρυπτογράφησης
*              κειμένου (κωδικοί, κλειδιά API κ.λπ.) με τον CL_SEC_SXML_WRITER.
*              Ο αλγόριθμος δίνεται στο selection screen
*              (default: AES-128 ECB).
*
*  - Κρυπτογράφηση: δίνεις κείμενο. Αν δεν δώσεις κλειδί, φτιάχνεται
*    νέο (generate_key). Βγαίνει το κρυπτογραφημένο (Base64) και το
*    κλειδί (HEX).
*  - Αποκρυπτογράφηση: δίνεις το κρυπτογραφημένο (Base64) και το
*    κλειδί (HEX). Βγαίνει το αρχικό κείμενο.
*
*  Σημειώσεις:
*  - Το κρυπτογραφημένο βγαίνει σε Base64 (και όχι μετατροπή με
*    codepage), γιατί είναι binary και αλλιώς χαλάει.
*  - Το κείμενο μετατρέπεται σε UTF-8 (4110), για να δουλεύουν και
*    τα ελληνικά.
*  - Το κλειδί ΔΕΝ αποθηκεύεται πουθενά από το πρόγραμμα. Κράτα το.
*  - Τα κείμενα είναι μέσα στον κώδικα ως 'κείμενο'(xxx). Για να
*    δημιουργηθούν τα text symbols: Goto -> Text Elements -> Text
*    Symbols -> Compare (ή διπλό κλικ στο (xxx)).
*&---------------------------------------------------------------------*
REPORT zancfr_crypt LINE-SIZE 255.

CONSTANTS: gc_algorithm TYPE string   " default αλγόριθμος στο selection screen
             VALUE 'http://www.portaldasfinancas.gov.pt/SAFT#aes128-ecb',
           gc_utf8_enc  TYPE abap_encod VALUE '4110',  " UTF-8 για string_to_xstring
           gc_utf8_cp   TYPE cpcodepage VALUE '4110',  " UTF-8 για xstring_to_string
           gc_hex_chars TYPE string     VALUE '0123456789ABCDEF'.

*----------------------------------------------------------------------*
* Selection screen
*----------------------------------------------------------------------*
" Οι τίτλοι gv_t01/gv_t02 δηλώνονται αυτόματα από το FRAME TITLE
" και γεμίζουν στο INITIALIZATION
SELECTION-SCREEN BEGIN OF BLOCK b1 WITH FRAME TITLE gv_t01.
PARAMETERS: p_enc RADIOBUTTON GROUP rg1 DEFAULT 'X' USER-COMMAND rad,
            p_dec RADIOBUTTON GROUP rg1.
SELECTION-SCREEN END OF BLOCK b1.

SELECTION-SCREEN BEGIN OF BLOCK b2 WITH FRAME TITLE gv_t02.
" Αλγόριθμος (URI του CL_SEC_SXML_WRITER), π.χ. ...#aes128-ecb
PARAMETERS: p_alg  TYPE char255 LOWER CASE OBLIGATORY,
" Κείμενο για κρυπτογράφηση ή κρυπτογραφημένο (Base64) για αποκρυπτογράφηση
            p_text TYPE char255 LOWER CASE OBLIGATORY,
" Κλειδί σε HEX. Στην κρυπτογράφηση: κενό = νέο κλειδί
            p_key  TYPE char64  LOWER CASE.
SELECTION-SCREEN END OF BLOCK b2.

*----------------------------------------------------------------------*
* Τίτλοι blocks
*----------------------------------------------------------------------*
INITIALIZATION.
  gv_t01 = 'Ενέργεια'(b01).
  gv_t02 = 'Δεδομένα'(b02).
  p_alg  = gc_algorithm.   " default αλγόριθμος

*----------------------------------------------------------------------*
* Έλεγχοι
*----------------------------------------------------------------------*
AT SELECTION-SCREEN.
  " Στην αποκρυπτογράφηση το κλειδί είναι υποχρεωτικό
  IF sy-ucomm = 'ONLI' AND p_dec = abap_true AND p_key IS INITIAL.
    MESSAGE 'Για αποκρυπτογράφηση δώσε το κλειδί (HEX)'(001) TYPE 'E'.
  ENDIF.

*----------------------------------------------------------------------*
* Κύρια ροή
*----------------------------------------------------------------------*
START-OF-SELECTION.

  IF p_enc = abap_true.
    PERFORM encrypt_text.
  ELSE.
    PERFORM decrypt_text.
  ENDIF.

*&---------------------------------------------------------------------*
*& Form ENCRYPT_TEXT
*&---------------------------------------------------------------------*
* Κείμενο -> κρυπτογραφημένο (Base64). Αν δεν δόθηκε κλειδί, φτιάχνει νέο.
*----------------------------------------------------------------------*
FORM encrypt_text.

  DATA: lv_alg      TYPE string,
        lv_text     TYPE string,
        lv_text_x   TYPE xstring,
        lv_key_x    TYPE xstring,
        lv_key_hex  TYPE string,
        lv_cipher_x TYPE xstring,
        lv_cipher   TYPE string,
        lv_new_key  TYPE abap_bool,
        lo_error    TYPE REF TO cx_root,
        lv_error    TYPE string.

  lv_alg = p_alg.
  CONDENSE lv_alg NO-GAPS.

  " Κλειδί: αυτό που δόθηκε ή νέο (το μήκος εξαρτάται από τον αλγόριθμο)
  IF p_key IS INITIAL.
    TRY.
        lv_key_x = cl_sec_sxml_writer=>generate_key( algorithm = lv_alg ).
      CATCH cx_root INTO lo_error.
        lv_error = lo_error->get_text( ).
        WRITE: / 'Λάθος στη δημιουργία κλειδιού (αλγόριθμος;):'(012), lv_error.
        RETURN.
    ENDTRY.
    IF lv_key_x IS INITIAL.
      WRITE: / 'Δεν δημιουργήθηκε κλειδί - έλεγξε τον αλγόριθμο.'(013).
      RETURN.
    ENDIF.
    lv_new_key = abap_true.
  ELSE.
    PERFORM hex_to_xstring USING p_key CHANGING lv_key_x.
    IF lv_key_x IS INITIAL.
      RETURN.
    ENDIF.
  ENDIF.

  lv_text = p_text.

  TRY.
      " Κείμενο -> bytes (UTF-8)
      lv_text_x = cl_bcs_convert=>string_to_xstring( iv_string   = lv_text
                                                     iv_codepage = gc_utf8_enc ).

      cl_sec_sxml_writer=>encrypt(
        EXPORTING
          plaintext  = lv_text_x
          key        = lv_key_x
          algorithm  = lv_alg
        IMPORTING
          ciphertext = lv_cipher_x ).
    CATCH cx_root INTO lo_error.
      lv_error = lo_error->get_text( ).
      WRITE: / 'Λάθος στην κρυπτογράφηση:'(002), lv_error.
      RETURN.
  ENDTRY.

  " Το κρυπτογραφημένο είναι binary -> Base64 για να αποθηκεύεται ως κείμενο
  lv_cipher = cl_http_utility=>encode_x_base64( lv_cipher_x ).

  " Κλειδί σε HEX (π.χ. 32 χαρακτήρες για AES-128, 64 για AES-256)
  lv_key_hex = lv_key_x.

  WRITE: / 'ΚΡΥΠΤΟΓΡΑΦΗΣΗ'(003) COLOR COL_HEADING.
  ULINE.
  WRITE: / 'Κρυπτογραφημένο (Base64):'(004).
  WRITE: / lv_cipher.
  SKIP.
  IF lv_new_key = abap_true.
    WRITE: / 'ΝΕΟ κλειδί (HEX) - κράτα το, χωρίς αυτό δεν γίνεται αποκρυπτογράφηση:'(005)
           COLOR COL_NEGATIVE.
  ELSE.
    WRITE: / 'Κλειδί (HEX):'(006).
  ENDIF.
  WRITE: / lv_key_hex.

ENDFORM.

*&---------------------------------------------------------------------*
*& Form DECRYPT_TEXT
*&---------------------------------------------------------------------*
* Κρυπτογραφημένο (Base64) + κλειδί (HEX) -> αρχικό κείμενο
*----------------------------------------------------------------------*
FORM decrypt_text.

  DATA: lv_alg        TYPE string,
        lv_cipher     TYPE string,
        lv_cipher_x   TYPE xstring,
        lv_key_x      TYPE xstring,
        lv_decipher_x TYPE xstring,
        lv_decipher   TYPE string,
        lo_error      TYPE REF TO cx_root,
        lv_error      TYPE string.

  lv_alg = p_alg.
  CONDENSE lv_alg NO-GAPS.

  PERFORM hex_to_xstring USING p_key CHANGING lv_key_x.
  IF lv_key_x IS INITIAL.
    RETURN.
  ENDIF.

  " Base64 -> bytes
  lv_cipher = p_text.
  CONDENSE lv_cipher NO-GAPS.
  lv_cipher_x = cl_http_utility=>decode_x_base64( lv_cipher ).
  IF lv_cipher_x IS INITIAL.
    WRITE: / 'Το κρυπτογραφημένο δεν είναι έγκυρο Base64.'(007).
    RETURN.
  ENDIF.

  TRY.
      cl_sec_sxml_writer=>decrypt(
        EXPORTING
          ciphertext = lv_cipher_x
          key        = lv_key_x
          algorithm  = lv_alg
        IMPORTING
          plaintext  = lv_decipher_x ).
    CATCH cx_root INTO lo_error.
      " Συνήθως: λάθος κλειδί ή λάθος κρυπτογραφημένο
      lv_error = lo_error->get_text( ).
      WRITE: / 'Λάθος στην αποκρυπτογράφηση (λάθος κλειδί;):'(008), lv_error.
      RETURN.
  ENDTRY.

  " Αφαίρεση padding (το AES συμπληρώνει σε μπλοκ των 16 bytes)
  PERFORM remove_padding CHANGING lv_decipher_x.

  " bytes (UTF-8) -> κείμενο
  lv_decipher = cl_bcs_convert=>xstring_to_string( iv_xstr = lv_decipher_x
                                                   iv_cp   = gc_utf8_cp ).

  WRITE: / 'ΑΠΟΚΡΥΠΤΟΓΡΑΦΗΣΗ'(009) COLOR COL_HEADING.
  ULINE.
  WRITE: / 'Αρχικό κείμενο:'(010).
  WRITE: / lv_decipher.

ENDFORM.

*&---------------------------------------------------------------------*
*& Form HEX_TO_XSTRING
*&---------------------------------------------------------------------*
* Κλειδί σε HEX (π.χ. 3F2A...) -> xstring. Κενό αποτέλεσμα = λάθος.
*----------------------------------------------------------------------*
FORM hex_to_xstring USING    iv_hex TYPE clike
                    CHANGING cv_x   TYPE xstring.

  DATA: lv_hex TYPE string,
        lv_len TYPE i.

  CLEAR cv_x.

  lv_hex = iv_hex.
  CONDENSE lv_hex NO-GAPS.
  TRANSLATE lv_hex TO UPPER CASE.

  " Μόνο 0-9 και A-F, ζυγός αριθμός χαρακτήρων (2 χαρακτήρες = 1 byte).
  " Το σωστό μήκος το ελέγχει ο αλγόριθμος (AES-128 = 32, AES-256 = 64).
  lv_len = strlen( lv_hex ).
  IF lv_len = 0 OR lv_len MOD 2 <> 0 OR lv_hex CN gc_hex_chars.
    WRITE: / 'Το κλειδί πρέπει να είναι σε HEX (0-9, A-F), ζυγός αριθμός χαρακτήρων.'(011).
    RETURN.
  ENDIF.

  cv_x = lv_hex.

ENDFORM.

*&---------------------------------------------------------------------*
*& Form REMOVE_PADDING
*&---------------------------------------------------------------------*
* Το AES συμπληρώνει το κείμενο σε μπλοκ των 16 bytes:
*  - PKCS7: N bytes με τιμή N στο τέλος (π.χ. 8 x 08)
*  - Μηδενικά: bytes 00 στο τέλος
* Τα αφαιρούμε για να μείνει μόνο το αρχικό κείμενο.
*----------------------------------------------------------------------*
FORM remove_padding CHANGING cv_x TYPE xstring.

  DATA: lv_len    TYPE i,
        lv_pos    TYPE i,
        lv_pad    TYPE i,
        lv_byte   TYPE x LENGTH 1,
        lv_last   TYPE x LENGTH 1,
        lv_ok     TYPE abap_bool,
        lv_newlen TYPE i.

  lv_len = xstrlen( cv_x ).
  IF lv_len = 0.
    RETURN.
  ENDIF.

  " Τελευταίο byte = πόσα bytes padding (PKCS7)
  lv_pos  = lv_len - 1.
  lv_last = cv_x+lv_pos(1).
  lv_pad  = lv_last.

  IF lv_pad >= 1 AND lv_pad <= 16 AND lv_pad <= lv_len.
    " Όλα τα τελευταία lv_pad bytes πρέπει να έχουν την ίδια τιμή
    lv_ok = abap_true.
    lv_pos = lv_len - lv_pad.
    DO lv_pad TIMES.
      lv_byte = cv_x+lv_pos(1).
      IF lv_byte <> lv_last.
        lv_ok = abap_false.
        EXIT.
      ENDIF.
      lv_pos = lv_pos + 1.
    ENDDO.
    IF lv_ok = abap_true.
      lv_newlen = lv_len - lv_pad.
      cv_x = cv_x(lv_newlen).
      RETURN.
    ENDIF.
  ENDIF.

  " Αλλιώς: μηδενικό padding (bytes 00 στο τέλος)
  WHILE xstrlen( cv_x ) > 0.
    lv_pos  = xstrlen( cv_x ) - 1.
    lv_byte = cv_x+lv_pos(1).
    IF lv_byte <> '00'.
      EXIT.
    ENDIF.
    cv_x = cv_x(lv_pos).
  ENDWHILE.

ENDFORM.

*----------------------------------------------------------------------*
* SELECTION TEXTS (δεν γράφονται στον κώδικα - Goto -> Text Elements ->
* Selection Texts)
* P_ENC   Κρυπτογράφηση
* P_DEC   Αποκρυπτογράφηση
* P_ALG   Αλγόριθμος
* P_TEXT  Κείμενο / Κρυπτογραφημένο
* P_KEY   Κλειδί (HEX)
*----------------------------------------------------------------------*
