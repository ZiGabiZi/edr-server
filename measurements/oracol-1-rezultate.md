# Oracolul: rezultatele

Rezultatele rulării pre-înregistrate în [`oracol-1.md`](oracol-1.md) (commit
`d0d64d9`, împins înainte de rulare). Verdictele, câte un rând pe conținut, sunt
în [`oracol-1-verdicte.csv`](oracol-1-verdicte.csv), publicate înaintea oricărei
rulări de protocol.

Cifrele de aici se refac din tabelul de verdicte și din manifestul public
(`Malware_Lab`, `Manifest/manifest.csv`). Doar apartenența la RDS vine din
evenimentele lui `masuratoare-2.5-parc-esalonat-r2`.

## 1. Pe scurt

La `θ = 10`, oracolul dă `malițios` **88 din cele 1494 de conținuturi**. Toate 88
sunt etichetate malițioase.

| Ce | Rezultatul | Ce înseamnă |
|---|---|---|
| `N` | **88** | sub 100, deci **nu susținem nimic despre rata ratărilor** (`METRICS.md` §4.3) |
| din RDS | **0 din 575** | la punctul declarat, închiderile de la T0 nu pot produce nicio ratare pe acest corpus |
| scanări nereușite | **0** | niciun conținut nu ajunge la `fără referință` |
| PE-uri malițioase prinse | **28 din 138** | sub intervalul prezis, 40–85 |

## 2. Rulările și criteriile de oprire

Două rulări complete, pe 15 decembrie 2026, pe aceeași gazdă. Tabelele au fost
scrise la 22:23 și la 23:00, ora României.

| Criteriul (secțiunea 9 din pre-înregistrare) | Verificat |
|---|---|
| amprentele motorului, rulesetului și extensiilor | verificate de script la fiecare pornire |
| celelalte condiții din secțiunea 2 | verificate înaintea primei rulări: codul de la `8a21a5c`, Python, YARA, bibliotecile, Windows |
| cel mult 15 scanări nereușite | 0 |
| nicio eroare a motorului | niciuna |
| a doua rulare dă același tabel | da, octet cu octet |

SHA-256 al ambelor tabele, cu LF:
`7e83172dc09fcc381b9db8d101233424e54f7af80be41033d510d8214b3321a4`. Tabelul are
1494 de rânduri, exact amprentele din manifest, toate cu motorul `2+ff93ee5eeff1`.

Nicio pornire întreruptă și nicio abatere de la pre-înregistrare.

## 3. Predicțiile față de rezultat, la `θ = 10`

| Ce | Prezis | Intervalul | Rezultatul | |
|---|---|---|---|---|
| malițioase, PE (138) | 60 | 40–85 | **28** | ✗ sub interval |
| malițioase, alte formate (192) | 50 | 25–85 | 60 | ✓ |
| toate malițioasele (330) | 110 | 70–165 | 88 | ✓ |
| din RDS (575) | 0 | 0–2 | 0 | ✓ |
| toate benignele (1164) | 1 | 0–8 | 0 | ✓ |
| `N` | 111 | 70–173 | 88 | ✓ |
| scanări nereușite (1494) | 0 | 0–3 | 0 | ✓ |

**Predicția pentru PE-uri a fost greșită.** Se sprijinea și pe cele 45 de PE-uri
malițioase cu numele familiei în numele vreunei reguli. YARA a prins doar 11
dintre ele. O regulă pentru o familie recunoaște anumite variante, nu orice
mostră care îi poartă numele. Explicația e scrisă după rezultat.

## 4. Răspunsurile

**Î1, verdictele.** 88 `malițios`, 1406 `nedetectat`, niciun `analysis_failed`.

**Î2, `N`.** 88, toate etichetate malițioase. Sub 100, limita `3/N` nu se
folosește, nici dacă protocolul va avea zero ratări. Cele două mostre declarate
neviabile au ieșit `nedetectat`, cu scorul 0, deci `N` e același cu sau fără ele.

**Î3, fișierele din RDS.** 0 din 575; interval Wilson de 95%: 0–0,66%. Limita
de 0,52% din `METRICS.md` §4.3 vine din regula `3/N`, care e unilaterală. La
`α = 1`, ratările puteau veni doar din ele, deci `t0-min-1` nu are ce rata pe
acest corpus. Criteriul 4 se judecă totuși la rularea protocolului, nu aici.

**Î4, scanările.** Nicio scanare nereușită. Cazul defavorabil e identic cu
rezultatul principal.

**Î5, YARA pe fișierele care nu sunt PE.** Prinde 14 din cele 192 de malițioase
(7,3%; 4,4–11,9%). **E o limită a oracolului.** Rulesetul nu se schimbă și nu se
completează.

## 5. Contextul

Tabelele de aici nu intră în criterii.

### Pe strat și pe familia din conținut

| Stratul | Conținuturi | `malițios` la `θ = 10` |
|---|---|---|
| malițioase | 330 | 88 (26,7%; 22,2–31,7%) |
| benigne, sistem | 700 | 0 |
| benigne, instalatoare | 300 | 0 |
| benigne, compilate | 164 | 0 |

Malițioasele, după cine decide. „Doar structura” înseamnă că nicio regulă YARA nu
s-a potrivit:

| Familia | Conținuturi | `malițios` | prin YARA | doar structura |
|---|---|---|---|---|
| PE | 138 | 28 | 23 | 5 |
| script | 113 | 50 | 5 | 45 |
| `html` | 28 | 3 | 2 | 1 |
| `lnk` | 21 | 5 | 5 | 0 |
| `msi` | 16 | 1 | 1 | 0 |
| arhive | 11 | 1 | 1 | 0 |
| altele | 3 | 0 | 0 | 0 |
| **total** | **330** | **88** | **37** | **51** |

- **Structura decide mai mult decât YARA.** La trei dintre cele 37 de mostre prinse
  de YARA, și structura singură ajungea la `θ`.
- **S-au potrivit 36 de reguli din 4730,** toate doar pe malițioase. Cea mai
  frecventă, `SIGNATURE_BASE_EXT_EXPL_ZTH_LNK_EXPLOIT_A`, a prins toate cele 5
  `lnk`-uri.
- **Semnătura validă n-a ascuns nimic:** o au 14 malițioase (9 PE, 5 `msi`), dar
  niciuna nedetectată n-ar fi ajuns la `θ` fără cele −4 puncte.

### Celelalte praguri

| | `θ = 5` | **`θ = 10`** | `θ = 15` |
|---|---|---|---|
| malițioase (330) | 167 | **88** | 46 |
| benigne (1164) | 52 | **0** | 0 |
| din RDS (575) | 12 | **0** | 0 |

La `θ = 5`, oracolul prinde aproape de două ori mai multe mostre, dar marchează și
52 de fișiere benigne (37 de instalatoare, 15 de sistem), toate prin grupul
`pe_ambalat`. La `θ = 15` nu are nicio alarmă falsă, ca la 10, dar prinde
jumătate.

### Indicatorii structurali

La câte conținuturi s-a aprins fiecare:

| Indicatorul | Malițioase | Benigne |
|---|---|---|
| `pe_entropie_sectiune` | 30 | 109 |
| `pe_intrare_anormala` | 18 | 85 |
| `pe_import_injectare` | 10 | 2 |
| `pe_semnatura_valida` | 9 | 278 |
| `pe_sectiune_wx` | 6 | 23 |
| `pe_nume_ambalator` | 3 | 23 |
| `pe_importuri_minime` | 2 | 16 |
| `pe_import_antidepanare` | 2 | 58 |
| `pe_antet_anormal` | 2 | 0 |
| `script_ofuscare` | 39 | 0 |
| `script_evaziune` | 37 | 0 |
| `script_codare` | 33 | 0 |
| `script_executie_dinamica` | 29 | 0 |
| `script_descarcare` | 22 | 0 |
| `lnk_interpretor` | 19 | 0 |
| `lnk_argumente_umplute` | 5 | 0 |
| `html_blob_codat` | 3 | 0 |
| `html_contrabanda` | 1 | 0 |
| `msi_actiune_executabila` | 14 | 19 |
| `msi_semnatura_valida` | 5 | 56 |
| `extensie_nepotrivita`, `arhiva_criptata`, `arhiva_imbricata` | 0 | 0 |

Coloanele nu se compară direct: sunt 138 de PE-uri malițioase și 1038 benigne. La
scripturi, `lnk` și `html`, corpusul are 162 de malițioase și doar 11 benigne.

## 6. Ce rezultă

- **Oracolul e prudent:** nicio alarmă falsă pe 1164 de benigne, dar prinde doar
  un sfert din malițioase. Protocolul se măsoară față de el, nu față de etichete,
  deci un acord bun nu va însemna o detecție bună.
- **Despre rata ratărilor nu se poate susține nimic** cu acest oracol și acest
  corpus. Rămâne cifra pentru RDS, 0 din 575.
- **Zero alarme false nu se poate extinde la scripturi.** Corpusul are doar 11
  scripturi benigne, iar în proba dinaintea rulării motorul a marcat 27 din 986,
  toate `.js`.
- **Motorul, regulile și pragul rămân cum sunt.** `θ = 5` nu înlocuiește
  `θ = 10`, deși prinde mai mult.

Limitele din secțiunea 8 a pre-înregistrării rămân toate.
