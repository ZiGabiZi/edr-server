# Testul de putere: pre-înregistrarea

Protocolul are două trepte între hash și fișierul întreg: T1, vectorul de
trăsături, și T2, câteva regiuni din fișier. Testul întreabă dacă merită
păstrate: o treaptă rămâne doar dacă închide ceva și economisește octeți
(`PROTOCOL.md` §2.4). Se face offline, față de oracolul publicat, înaintea
codului de protocol.

Fișierul acesta fixează condițiile, criteriul și oprirea. E comis și împins
**înainte** de rulare: până la acest commit, regulile YARA n-au rulat pe nicio
regiune din corpus și niciun bilanț de octeți n-a fost calculat.

Măsurătoarea va sta în `putere-1-regiuni.csv`, bilanțul în `putere-1-bilant.csv`,
iar concluzia în `putere-1-rezultate.md`.

## 1. Ce se măsoară

| # | Întrebarea | Cum se răspunde |
|---|---|---|
| Î1 | Rămâne T1 pe scară? | scara `T0-T1-T3` față de `T0-T3` |
| Î2 | Rămâne T2 pe scară? | scara cu T2 față de cea rămasă după Î1 |
| Î3 | Câte conținuturi închide fiecare treaptă, pe fiecare braț? | context |
| Î4 | Ce se schimbă la `α < 1`: câte se închid mai devreme și câte sunt ratări? | context: frontiera din `PROTOCOL.md` §4.2 |
| Î5 | Depinde răspunsul pentru T2 de mărimea plafonului? | context: 16 KiB lângă 64 KiB |

## 2. Criteriul

E cel din `PROTOCOL.md` §2.4, împins pe 16 decembrie 2026 (`dc31d01`). O treaptă
are putere doar dacă le îndeplinește pe amândouă:

1. închide cel puțin un conținut pe care treptele de dinainte îl lasă deschis;
2. scara cu ea trimite mai puțini octeți decât scara fără ea, și după ce cel mai
   mare fișier închis de ea e scos din amândouă.

**Unde se judecă:** brațul rece, `θ = 10`, `α = 1`, banda `t0-min-1`, plafonul T2
de 64 KiB. În tabel, cele două rânduri care hotărăsc au `hotaraste = da`.

**Costurile:**

| Cererea | Octeți |
|---|---|
| T1 | 1024 |
| T2 | 1024 plus regiunile |
| T3 | fișierul întreg |

Cei 1024 de octeți sunt o judecată, aleasă larg. Octeții comuni a două regiuni se
numără de două ori, fiindcă fiecare regiune se trimite separat. Un fișier care
încape în plafon sare peste T2 și nu plătește nimic pentru el. Fiecare conținut
se numără o singură dată, oricâte mașini îl au.

## 3. Condițiile

| Ce | Valoarea |
|---|---|
| versiunea motorului | 2 |
| amprenta codului motorului | `ff93ee5eeff153818b8e03baa9277925887fb47c1f1933b54beb56a48d9f53bb` |
| amprenta rulesetului | `4029e63457f5e7acfd2f93a9155649ebeaf9bd06e29712c031c4ecfd0738c718` |
| reguli timpurii | 4373 din 4730 |
| YARA | `yara-python` 4.5.4, limita unei scanări 180 s |
| interpretorul | Python 3.12.10, 64 de biți |
| bibliotecile | cele fixate în `requirements-dev.txt` și `requirements.txt`, la `dc31d01` |
| gazda | Windows 10 Pro 22H2, build 19045, aceeași ca la `oracol-1` |

Codul testului nu intră în amprenta motorului, deci se numește separat. Amprentele
sunt SHA-256, cu LF:

| Fișierul | Ce face | Amprenta |
|---|---|---|
| [`regiuni.py`](regiuni.py) | taie regiunile, după `PROTOCOL.md` §2.3 | `815e1a822438d6b9ab4a8c5ba29c4653de1d404982e79540bb0f4a7593d76c47` |
| [`putere.py`](putere.py) | rulează regulile timpurii pe regiuni | `8aaec7a1f26d46e1f275230a23496d9852918edf1f91cdddd5778c5767916cd8` |
| [`putere_bilant.py`](putere_bilant.py) | face bilanțul, din tabele | `feebbd763f8f30d42c1b104c9ad8292f4a2649911b9afcd6e719b423097ce314` |

## 4. Datele

| Ce | Valoarea |
|---|---|
| conținuturi distincte în corpus | 1494 |
| manifestul, SHA-256 | `f8cbfb85b1b28c67baf496bf56860ddbac41b93d18a61cce29afde0a26683490` |
| extensiile, [`oracol-1-extensii.csv`](oracol-1-extensii.csv), cu LF | `66437a29042cae9b3a5b28d9378e0bfc6902ae8382d66834e7a5b3a6c612a747` |
| oracolul, [`oracol-1-verdicte.csv`](oracol-1-verdicte.csv), cu LF | `7e83172dc09fcc381b9db8d101233424e54f7af80be41033d510d8214b3321a4` |
| evenimentele lui `masuratoare-2.5-parc-esalonat-r2`, SHA-256 | `6f7d508d49d5f92f5652ce7c88ed1668cfa0aff23074d0b2011596e8ae2cc0a6` |

Din evenimente se ia doar dispoziția de la T0. Exportul conține căi de pe
endpoint-uri, deci rămâne pe gazdă. Dispoziția fiecărui conținut măsurat apare în
`putere-1-regiuni.csv`.

| Dispoziția | Conținuturi | Brațul rece | Brațul semiînzestrat |
|---|---|---|---|
| `known_software` (RDS) | 575 | închis la T0 | închis la T0 |
| `known_malicious` | 330 | urcă | închis la T0 |
| `unknown` | 589 | urcă | urcă |
| **urcă la T1** | | **919** | **589** |

Pentru T1 ajunge tabelul oracolului, care are vectorul fiecărui conținut. Pentru
T2 se citesc cele 919 fișiere.

## 5. Ce se știa înainte

**Din tabelele deja publicate:**
- la `α = 1`, T1 închide 54 de conținuturi în brațul rece: 51 prinse doar de
  structură și 3 la care structura singură ajungea la `θ`. Trec de T1 865, deci
  peste pragul de 100 al criteriului 1 (`METRICS.md` §3.7);
- T2 poate închide cel mult celelalte 34 din cele 88 date `malițios` de oracol;
- în brațul semiînzestrat, la `α = 1`, T1 și T2 nu pot închide nimic: oracolul nu
  dă `malițios` niciunul din cele 589;
- la `α = 0`, T1 închide tot, cu 34 de ratări.

**Despre mărimi,** în brațul rece: 334 de fișiere au cel mult 64 KiB, 184 sunt
între 64 KiB și 1 MiB, iar 401 trec de 1 MiB. Deci la T2 ajung cel mult 585.

**Despre reguli,** numărat pe textul lor, nu pe corpus: 1906 din cele 4373 de
reguli timpurii citesc octeți de la începutul fișierului. De aceea au fost
adăugați primii 512 octeți la `msi` și arhive, înainte de acest fișier.

**Ce se putea calcula și nu s-a calculat:** vectorii, verdictele și mărimile sunt
publice, deci bilanțul lui T1 și frontiera lui `α` se puteau afla dinainte. Nu au
fost calculate, nici mărimile celor 54 sau ale celor 34. Asta nu se poate dovedi
din afară. Pentru T2 nu exista nicio cifră: cere rularea regulilor pe regiuni.

**Probe în afara corpusului,** pe fișiere din Windows și din programele instalate,
după ce s-au sărit cele cu SHA-256 în manifest:
- regiunile a 1248 de fișiere (PE, `msi` și arhive), la ambele plafoane, comparate
  cu o a doua implementare, scrisă separat: nicio diferență;
- scanarea T2 a 69 de DLL-uri, pentru timp: 3,3 secunde, nicio scanare nereușită.

Bilanțul a fost comparat la fel, cu o a doua implementare, pe 400 de corpusuri
inventate: nicio diferență. După probe nu s-a schimbat nimic în criteriu sau în
plafon.

## 6. Fără predicții

Testul nu are cifre prezise, deși ghidul din [README](README.md) le cere și
`oracol-1` le-a avut. E o hotărâre luată înaintea rulării: răspunsul vine din
aplicarea criteriului de mai sus, nu din comparația cu o așteptare. Câteva
estimări au apărut la discutarea planului, fără niciun calcul, și au fost
retrase; nu se folosesc la citirea rezultatelor.

## 7. Cum se citesc rezultatele

- **O treaptă fără putere iese din scara implicită** și se raportează. Nu e un
  eșec, e un rezultat (`PROTOCOL.md` §2.4).
- **Dacă T1 iese,** T2 se judecă față de `T0-T3`, iar vectorul pleacă odată cu
  cererea T2. Scara rămasă după T1 se hotărăște o singură dată, la punctul
  declarat, și se folosește pe toate rândurile.
- **Contextul nu schimbă răspunsul.** Dacă T2 nu are putere la 64 KiB, dar ar avea
  la 16 KiB, la alt `θ` sau la alt `α`, T2 iese, iar diferența se raportează. Alt
  plafon ar cere o pre-înregistrare nouă.
- **Ratările la `α < 1`** sunt prețul relaxării și se numără față de oracol.
  Oracolul dă `malițios` doar 88 de conținuturi, sub 100, deci nu se susține
  nicio rată (`METRICS.md` §4.3).
- **O scanare nereușită la T2** înseamnă „nu știu”: conținutul urcă la T3 și a
  plătit degeaba regiunile. Se raportează câte sunt și de ce.
- **O regulă potrivită, dar nedovedită** pe octeții primiți (`PROTOCOL.md` §3.1)
  nu închide nimic. Se numără separat.

## 8. Limitele, declarate dinainte

- **Răspunsul e despre octeți.** Latența nu se măsoară, iar ce divulgă regiunile
  despre fișier nu se judecă.
- **Depinde de oracol.** El prinde 88 de conținuturi din 1494. Cu reguli care
  prind mai mult, T2 ar putea închide mai mult.
- **Depinde de mărimile din corpus,** care nu e un eșantion aleator. Scoaterea
  celui mai mare fișier apără de un singur caz extrem, nu de mai multe.
- **Cei 1024 de octeți pe cerere** sunt o judecată. Plicul adevărat nu există
  încă.
- **Cererea T3 economisită nu se scade,** deci socoteala e puțin în defavoarea
  treptelor.

## 9. Oprirea

1. **Amprente diferite** de cele de aici: scripturile nu pornesc.
2. **O condiție pe care scripturile n-o verifică** s-a schimbat: rularea nu începe
   până nu e refăcută.
3. **Rulare întreruptă:** se reia identic și se declară. Fiecare tabel se scrie
   doar la sfârșit, întreg.
4. **O contrazicere cu oracolul** înseamnă un defect, iar bilanțul nu se scrie. E
   o contrazicere dacă T1 sau T2 închide `malițios` ce oracolul nu dă `malițios`,
   dacă apare o ratare la `α = 1` sau dacă la T2 se potrivește o regulă pe care
   oracolul n-a găsit-o pe fișierul întreg.
5. **Mai mult de 9 scanări nereușite** la plafonul de 64 KiB (1% din 919, o
   judecată): bilanțul nu se folosește până nu se află cauza.
6. **Alt număr de rânduri** decât 919: la fel.
7. **A doua rulare completă** trebuie să dea aceleași două tabele, octet cu octet.
   Altfel, rezultatele nu se folosesc până nu se află cauza.

Punctele 1 și 4 le verifică scripturile. Celelalte se verifică de mână, iar
rezultatele spun cum au ieșit.

Orice corectură după rulare cere o pre-înregistrare nouă, `putere-2`, iar prima
rulare rămâne publicată. **Un rezultat neplăcut nu e motiv de oprire.**

## 10. Rularea

Din `edr-server`, pe gazda unde stau fișierele, cu parola arhivelor în variabila de
mediu `EDR_SAMPLES_PASSWORD`. Mostrele se despachetează doar în memorie.

Înainte: commit-ul acestui fișier e împins; `git diff --quiet dc31d01 --
app/analysis pdp rules measurements/oracol.py` nu găsește nimic; manifestul are
amprenta de la secțiunea 4; `pip freeze` se potrivește cu fișierele de cerințe.

```
.venv\Scripts\python.exe -m measurements.putere --preregistration measurements/putere-1.md --manifest ..\Malware_Lab\Manifest\manifest.csv --extensions measurements/oracol-1-extensii.csv --sources <tabelul căilor, local> --events <exportul evenimentelor, local> --output measurements/putere-1-regiuni.csv

.venv\Scripts\python.exe -m measurements.putere_bilant --preregistration measurements/putere-1.md --verdicts measurements/oracol-1-verdicte.csv --regions measurements/putere-1-regiuni.csv --output measurements/putere-1-bilant.csv
```

A doua rulare folosește aceleași comenzi, cu ieșirile în afara repo-ului, iar
tabelele se compară prin SHA-256. Bilanțul se poate reface de oricine, fără corpus și
fără regulile YARA, din tabelul oracolului și din `putere-1-regiuni.csv`.
