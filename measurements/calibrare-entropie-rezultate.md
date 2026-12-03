# Calibrarea entropiei: rezultatele

Rezultatele rulării pre-înregistrate în
[`calibrare-entropie.md`](calibrare-entropie.md) (commit `9c15a89`, împins înainte
de rulare). Tabelele complete, generate de subcomanda `tabele`, sunt în
[`calibrare-entropie-tabele.md`](calibrare-entropie-tabele.md). Rularea a avut loc
pe 3 decembrie 2026, între 21:07 și ~21:45 UTC.

Măsurile brute, câte un rând pe fișier și variantă, sunt publicate fără căi:
[`calibrare-entropie-benigne.csv`](calibrare-entropie-benigne.csv) (B, 9251 de
rânduri), [`calibrare-entropie-upx.csv`](calibrare-entropie-upx.csv) (1800) și
[`calibrare-entropie-transformari.csv`](calibrare-entropie-transformari.csv)
(6000). Tabelele se refac din ele cu `Calibrare_Entropie.py tabele --benigne …
--upx … --transformari …` din `Malware_Lab` la `1791260`; pe copiile publicate
ies identice. Din coloana `sha256_original` a primului CSV se poate verifica și
amprenta lui B din pre-înregistrare.

## 1. Verdictul

Regula fixată dinainte a dat:

| Decizia | Rezultatul | De ce |
|---|---|---|
| **pragul T** | **7000** | ambii candidați prind peste 95% din P-upx ∪ S-cript (99,9% și 98,5%). De la 7000 la 7200, alarmele false pe B scad cu doar 1,1 puncte (3,4% → 2,3%), sub cele 2 cerute |
| **varianta 3 (blocuri)** | **nu intră; schema rămâne 1** | B1 și B2 prind toate fișierele S-mic atribuibile, dar ridică alarmele false pe B de la 3,4% la ~34%, adică cu peste 30 de puncte, față de cel mult 5 permise |

## 2. Criteriile de oprire

| Criteriul | Verificat |
|---|---|
| `Calibrare_Entropie.py` identic cu `1791260`, `pdp/` identic cu `3190ea2` | da, `git diff --quiet` înainte de rulare |
| Python 3.14.6, `pefile` 2024.8.26, `signify` 0.9.3, `olefile` 0.47 | da |
| pre-înregistrarea publică înainte de rulare | da, `9c15a89` pe `origin/main`; lista eșantionului are amprenta declarată |
| originalele din `upx.csv` și `transformari.csv` = lista celor 600 | da, ambele |
| `schimbat` + `eroare_pdp` în B ≤ 5% | 0 din 9251 |

Nicio abatere de la pre-înregistrare. Durate: B 38 min (13 254 MiB), `upx`
18 min, `transforma` 37 min, rulate în paralel.

## 3. Cifrele principale

**Maximul pe secțiune**, proporția aprinsă (interval Wilson de 95%):

| Setul | n | ≥ 7000 | ≥ 7200 |
|---|---|---|---|
| B (native) | 8144 | 3,4% [3,0–3,8] | 2,3% [2,0–2,7] |
| B-net | 1107 | 1,1% [0,6–1,9] | 0,8% [0,4–1,5] |
| `upx9` | 204 | 100% [98,2–100] | 93,6% [89,4–96,2] |
| `upxlzma` | 182 | 99,5% [97,0–99,9] | 98,9% [96,1–99,7] |
| S-cript | 589 | 100% [99,4–100] | 100% [99,4–100] |
| **P-upx ∪ S-cript** | 975 | **99,9%** [99,4–100] | **98,5%** [97,5–99,1] |
| S-mic | 290 | 7,2% [4,8–10,8] | 4,8% [2,9–7,9] |
| `l_xor4` | 589 | 78,4% [74,9–81,6] | 32,3% [28,6–36,1] |

B-amb e gol: niciun fișier din B nu are un nume de secțiune de ambalator.

**UPX a refuzat 66% (`-9`) și 70% (`--lzma`) din eșantion:** Control Flow
Guard 363 din 600, verificarea integrității 24, subsistem nesuportat 8, o
problemă de mărime a secțiunii 1, iar la `--lzma` încă 22 de fișiere
necompresibile.

**Î3, grupul `pe_ambalat`:** la UPX, entropia nu apare niciodată singură; numele
de secțiune și W+X sunt aprinse oricum. La S-cript, entropia e singurul membru
aprins la toate 589 de fișiere.

**Î4, blocurile:** pe S-mic, maximul pe secțiune se mișcă cu 0–198 de miimi
(mediana 30) și aprinde doar unde originalul era deja aprins. Blocul de 256 B
prinde toate cele 109–110 fișiere atribuibile. Însă **34,8% din B** au deja un
bloc de cel puțin 7000, iar banda B2 scoate doar ~1 punct din ele.

**Î5, în afara secțiunilor:** 6,7% din B au octeți nenuli în afara secțiunilor,
dar blocurile de acolo trec de 7000 doar la 0,1%. Overlay-ul de 64 KiB (O)
aprinde blocurile din afară la toate 600 de fișiere și maximul pe secțiune la
niciunul în plus față de original.

**Î6, regula cu două condiții:** prinde 81,7% din P-upx ∪ S-cript, față de
98,5% pentru maximul singur la 7199. Ratează mai ales la S-cript (77,6%), unde
restul fișierului trage `entropy` sub 6677.

## 4. Predicțiile față de rezultat

| Predicția | Rezultatul | |
|---|---|---|
| B la 7000: 10–40%, mai ales din `.rsrc` | 3,4%; `.rsrc` la 181 din 275 | ✗ nivelul, ✓ sursa |
| B la 7200: mai puține decât la 7000 | 2,3% | ✓ |
| B-net: direcția neprezisă | 1,1% | — |
| P-upx: ~50% refuzuri | 66–70% | ✗ mai multe |
| P-upx: ≥ 98% peste 7200 | `--lzma` 98,9%; `-9` 93,6% | ✗ la `-9` |
| S-cript: toate peste 7900 | minimul 7906 | ✓ |
| P-upx ∪ S-cript: recall ≥ 95% la ambele | 99,9% și 98,5% | ✓ |
| S-mic: ~240 de fișiere | 290 | ✗ mai multe |
| S-mic: secțiunea aprinde aproape doar unde originalul era aprins, mutare ≤ ~120 | da; mutarea maximă 198, mediana 30 | ✓ direcția, ✗ plafonul |
| S-mic: B1 > 90% din atribuibile | 100% | ✓ |
| L: XOR 1 neschimbat, XOR 4 majoritatea ≥ 7000 și puține ≥ 7200 | 6,3% (ca originalele); 78,4% și 32,3% | ✓ |
| L: base64 și umplutura sub 6500 | aprind doar cât originalele (secțiunile neatinse) | ✓ |
| O: secțiunile neschimbate, blocurile din afară aprinse la toate | da | ✓ |
| grupul: la UPX cu alt membru, la S-cript singură | da | ✓ |
| regula cu două condiții ratează o parte mare | 18,3% ratate | ✓, mai puțin decât pe probă |
| B2 reduce alarmele lui B1 doar parțial | 34,9% → 33,9% | ✓ |
| decizia: T neprezis; schema rămâne 1 | T = 7000; schema 1 | ✓ |

## 5. Valorile extreme, verificate de mână

Cele 20 de fișiere native din B cu cel mai mare maxim pe secțiune (7984–7999)
sunt toate programe legitime cu date comprimate sau criptate în secțiuni:
instalatoare și redistribuibile cu pachetul în `.rsrc` (Visual C++, OneDrive,
Edge, WebView2), coinstalatorul WDF, baza de tipuri MIME comprimată a lui Qt
(`.qtmimed`), microcodul Intel (`MCDATA`) și un anti-cheat cu o secțiune
proprie de 107 MB. Ultimul e probabil protejat intenționat, deci „împachetat
în sălbăticie” fără un nume de ambalator cunoscut. Pe toate cele 275 de alarme
false la 7000, secțiunea cu entropia maximă e `.rsrc` la 181, `.rdata` la 44,
`.data` la 14 și `.text` la 12.

Maximele pe bloc ajung la 8000 la fișiere cu maximul pe secțiune sub 7000.
8000 înseamnă că blocul conține fiecare dintre cele 256 de valori exact o dată,
ceea ce datele aleatoare nu fac practic niciodată. Sunt, probabil, tabele de
permutare sau de conversie, nu date criptate.

## 6. Ce rezultă

- **`pe_entropie_sectiune` se aprinde la `section_entropy_max ≥ 7000`.** Pe
  setul benign de pe această gazdă dă 3,4% alarme false, aproape toate din
  resurse comprimate.
- **Măsura pe blocuri de 256 B nu intră în motor:** prinde criptarea mică, dar
  aprinde o treime din programele benigne, din cauza tabelelor. Ce ratează
  măsura pe secțiune (S-mic, overlay-ul) rămâne o **limită declarată**.
- **Entropia contează în grup doar acolo unde ceilalți membri tac:** la UPX nu
  adaugă nimic, la criptarea fără nume cunoscute e singurul semnal.
- **Regula cu două condiții se abandonează:** ratează 18% din fișierele
  împachetate sau criptate, față de 1,5% pentru maximul singur.

Limitele de la secțiunea 9 a pre-înregistrării rămân: o singură gazdă,
ambalatorii proprii ai malware-ului absenți, definițiile provizorii ale
celorlalți membri ai grupului.
