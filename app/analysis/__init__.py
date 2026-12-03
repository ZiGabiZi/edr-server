"""
Motorul de analiză al protocolului de divulgare progresivă.
===========================================================

Judecă un fișier după regulile din contracts/PROTOCOL.md §3–§4: indicatorii,
grupurile, scorul, intervalul și decizia pe treaptă. Nu citește fișiere și nu
rulează YARA; primește vectorul T1 decodat de pdp.decode_vector.

Stă doar pe server și pe gazdă, nu pe agent.
"""
