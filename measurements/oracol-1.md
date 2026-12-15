# Oracolul: pre-înregistrarea

Oracolul e verdictul motorului de analiză pe fișierul întreg, pentru fiecare
conținut din corpus (`METRICS.md` §4.1, `PROTOCOL.md` §3.6). Față de el se
măsoară protocolul. Fișierul acesta fixează motorul, regulile, predicțiile și
criteriile de oprire. E comis și împins **înainte** de rulare: până la acest
commit, YARA și oracolul n-au rulat pe niciun fișier din corpus.

Verdictele vor sta în `oracol-1-verdicte.csv`, iar rezultatele în
`oracol-1-rezultate.md`. Amândouă se publică înaintea oricărei rulări de
protocol. Rularea nu trece prin server, deci `oracol-1` numește doar aceste
fișiere.

## 1. Ce se măsoară

| # | Întrebarea | La ce folosește |
|---|---|---|
| Î1 | Ce verdict dă motorul pe fiecare dintre cele 1494 de conținuturi? | referința protocolului |
| Î2 | Câte conținuturi dă `malițios`? | `N`, numitorul ratărilor (`METRICS.md` §4.3) |
| Î3 | Câte din cele 575 de conținuturi din RDS dă `malițios`? | criteriul 4 la punctul declarat |
| Î4 | Câte scanări nu reușesc? | categoria `fără referință` (`METRICS.md` §4.2) |
| Î5 | Câte conținuturi care nu sunt PE, etichetate malițioase, prinde YARA? | cât acoperă rulesetul în afara PE-urilor; context |

Afirmația lucrării e acordul cu oracolul, nu calitatea detecției. Comparația cu
etichetele se raportează doar ca context.

## 2. Condițiile

| Ce | Valoarea |
|---|---|
| versiunea motorului | 2 |
| amprenta codului motorului | `ff93ee5eeff153818b8e03baa9277925887fb47c1f1933b54beb56a48d9f53bb` |
| codul | `ZiGabiZi/edr-server`, commit `8a21a5c295d10f6e6a342d1b0119e596bf1c683b`; scriptul e `measurements/oracol.py` |
| sursa regulilor YARA | YARA Forge, pachetul `core`, release-ul `20260830`, ultimul dinaintea corpusului (31 august 2026) |
| SHA-256 al arhivei | `74917bc7f0e6c44c1ae1bec9c93fbb7de509a3f5c33184a40272840a91a6d3b4` |
| filtrul | doar regulile cu licență declarată, care citesc numai conținutul (`rules/ruleset.py`): rămân 4730 |
| amprenta rulesetului | `4029e63457f5e7acfd2f93a9155649ebeaf9bd06e29712c031c4ecfd0738c718` |
| YARA | `yara-python` 4.5.4 |
| limita unei scanări | 180 s |
| interpretorul | Python 3.12.10 (`tags/v3.12.10:0cc8128`), 64 de biți |
| bibliotecile | cele fixate în `requirements-dev.txt` și `requirements.txt`, la commit-ul de mai sus |
| gazda | Windows 10 Pro 22H2, build 19045 |

Scriptul verifică singur amprenta motorului, a rulesetului și a tabelului de
extensii. Restul se verifică de mână înainte de rulare (secțiunea 10).

## 3. Motorul

Un fișier e `malițios` când scorul lui ajunge la **`θ = 10`**. Scorul e suma
ponderilor aprinse. Un semn singur nu ajunge, două semne puternice independente
da, iar o regulă YARA decide singură, și peste o semnătură validă.

| Indicatorul | Familia | Clasa | Ponderea | Grupul | Dovada |
|---|---|---|---|---|---|
| `extensie_nepotrivita` | toate | ascundere | 5 | – | T1 |
| `pe_entropie_sectiune` | PE | ascundere | 5 | `pe_ambalat` | T1 |
| `pe_sectiune_wx` | PE | ascundere | 5 | `pe_ambalat` | T1 |
| `pe_intrare_anormala` | PE | ascundere | 5 | `pe_ambalat` | T1 |
| `pe_nume_ambalator` | PE | ascundere | 5 | `pe_ambalat` | T1 |
| `pe_importuri_minime` | PE | ascundere | 5 | `pe_ambalat` | T1 |
| `pe_import_injectare` | PE | comportament | 5 | – | T1 |
| `pe_import_antidepanare` | PE | anomalie | 2 | – | T1 |
| `pe_antet_anormal` | PE | anomalie | 2 | – | T1 |
| `pe_semnatura_valida` | PE | încredere | −4 | – | T1 |
| `script_descarcare` | script | comportament | 5 | – | T1 |
| `script_executie_dinamica` | script | comportament | 5 | – | T1 |
| `script_evaziune` | script | comportament | 5 | – | T1 |
| `script_codare` | script | ascundere | 5 | `script_ascuns` | T1 |
| `script_ofuscare` | script | ascundere | 5 | `script_ascuns` | T1 |
| `lnk_interpretor` | lnk | comportament | 5 | – | T1 |
| `lnk_argumente_umplute` | lnk | anomalie | 2 | – | T1 |
| `html_contrabanda` | html | comportament | 5 | – | T1 |
| `html_blob_codat` | html | ascundere | 5 | – | T1 |
| `msi_actiune_executabila` | msi | anomalie | 2 | – | T1 |
| `msi_semnatura_valida` | msi | încredere | −4 | – | T1 |
| `arhiva_criptata` | arhivă | ascundere | 5 | – | T1 |
| `arhiva_imbricata` | arhivă | anomalie | 2 | – | T1 |
| orice regulă din ruleset | toate | YARA | 15 | `yara` | T2 pentru regulile timpurii, T3 pentru restul |

**Un grup contează o singură dată,** oricâți membri aprinde. Condiția exactă și
sursa fiecărui indicator sunt în `app/analysis/indicators.py`, iar pragurile lor
în `app/analysis/params.py`; amândouă intră în amprenta motorului. Oracolul are
tot conținutul, deci evaluează toți indicatorii și toate regulile.

**O scanare nereușită nu înseamnă că nu s-a potrivit nimic.** Verdictul e
`malițios` doar dacă structura singură ajunge la `θ`; altfel e
`analysis_failed` (`PROTOCOL.md` §3.2).

**Criteriile se judecă doar la `θ = 10`.** Același motor se mai raportează, ca
măsură de robustețe, la `θ = 5` (YARA 10) și la `θ = 15` (YARA 20), în tabele
separate, marcate drept context. Un rezultat bun la unul dintre ele nu
înlocuiește unul slab la `θ = 10`.

## 4. Corpusul

| Ce | Valoarea |
|---|---|
| conținuturi distincte | 1494: 330 malițioase și 1164 benigne (700 de sistem, 300 de instalatoare, 164 de artefacte compilate) |
| amprenta compoziției | `37fbf57dc9dfda667fa93ff8ab6a8c67dd064e53a6ce382a3f6697fee689afe5` |
| manifestul, SHA-256 | `f8cbfb85b1b28c67baf496bf56860ddbac41b93d18a61cce29afde0a26683490` |
| tabelul de extensii | [`oracol-1-extensii.csv`](oracol-1-extensii.csv): `sha256`, `extensie`, `clasa` |
| amprenta tabelului de extensii, cu LF | `66437a29042cae9b3a5b28d9378e0bfc6902ae8382d66834e7a5b3a6c612a747` |
| codul care l-a generat | `ZiGabiZi/Malware_Lab`, commit `a0b8ac58244b31cb5fa5793936343f4be09e098d`, `Tabele_Oracol.py` |

**Extensia face parte din intrare** (`PROTOCOL.md` §3.7). Fiecare conținut are
una singură, aceeași în planul de populare și în căile raportate de agenți la
`masuratoare-2.5-parc-esalonat-r2`, pe toate cele 5784 de plasări. Mostrele
malițioase n-au un nume original: pe endpoint s-au numit
`{sha256}.{tipul declarat de MalwareBazaar}`. E o alegere a experimentului, care
poate schimba scorul.

**Rapoartele pe format folosesc familia recunoscută din conținut**
(`pdp.family.recognize`), fiindcă așa vede motorul fișierul. Clasa extensiei e
doar parte din cheia verdictului. După conținut sunt 138 de PE malițioase și 192
de alte formate; la benigne, 1038 și 126.

**Două mostre sunt declarate neviabile.** Niciuna nu poate rula în forma din
corpus:

| Mostra | Extensia | De ce |
|---|---|---|
| `5ee2f468…` | `exe` | un PE stricat de o conversie în UTF-8; antetul PE nu mai e unde îl arată fișierul |
| `f7f22ac7…` | `jar` | n-are antet ZIP; octeții par aleatori |

Rămân în corpus, fiindcă scoaterea lor după ce le-am văzut ar fi o excludere
făcută după fapt. Criteriile se judecă pe corpusul întreg, iar un rând separat
arată rezultatul fără ele. `ole2nls.dll`, un DLL pe 16 biți din Windows, e un
fișier valid într-un format vechi, deci se tratează ca oricare altul.

## 5. Ce s-a văzut înainte

**Despre corpus:**
- formatele, după extensie și după conținut, și mărimile (28,5 GiB în total; cel
  mai mare fișier are 826 MiB);
- numele familiilor de malware date de MalwareBazaar;
- rezultatele VirusTotal din manifest: cel puțin o detecție la 321 din cele 330 de
  malițioase și la 29 din cele 1164 de benigne;
- la cele 589 de benigne necunoscute RDS: au semnătură încorporată 159 din 188 de
  instalatoare PE, 30 din 135 de binare de sistem și niciunul din 144 de
  artefacte compilate;
- reputația la `masuratoare-2.5-parc-esalonat-r2`: 575 de conținuturi sunt în RDS
  (565 de sistem, 10 instalatoare), toate benigne; niciuna dintre cele 330 de
  mostre malițioase nu e acolo;
- scorul structural, fără YARA, al unui singur fișier din corpus, `ole2nls.dll`: 0;
- o valoare din spatele unui indicator: `IsDebuggerPresent` e importat de 363 din
  699 de PE-uri de sistem și de 91 din 232 de PE-uri din instalatoare (13
  decembrie). Numărătoarea s-a făcut în directoarele din care e ales corpusul; cel
  al instalatoarelor are și fișiere care n-au intrat în el. Măsurarea a confirmat
  o decizie deja luată și scrisă în cod, ca funcția asta să nu aprindă
  `pe_import_antidepanare`; lista lui nu s-a schimbat după ea.

Pe 13 și 14 decembrie, vectorii T1 ai celor 330 de mostre malițioase au fost
calculați, ca să comparăm versiunile de Python de pe gazdă și de pe VM-ul
serverului (`Comparare_Interpretoare.py`, din `Malware_Lab`). S-au afișat doar câte diferă
(niciunul), câte dau eroare (niciunul) și familia: 138 PE, 113 scripturi, 28
`html`, 21 `lnk`, 16 `msi`, 11 arhive și 3 de alt fel. Nu s-a văzut nicio valoare
de indicator și nu s-a calculat niciun scor. De atunci, condițiile indicatorilor,
ponderile și pragurile lor au rămas neschimbate.

**În afara corpusului, proba pe fișiere de pe gazdă** (15 decembrie 2026, sămânța
20261215). Motorul și rulesetul de la secțiunea 2 au rulat pe 5684 de fișiere
distincte din Windows și din programele instalate, presupuse benigne. Orice
fișier cu SHA-256 în manifest a fost sărit înainte de analiză.

| Setul | Fișiere | `malițios` la `θ = 10` | Cauza |
|---|---|---|---|
| sistem (`System32`, `SysWOW64`) | 2857 | 1 | `MRT.exe`, unealta Microsoft de eliminat malware, prinsă de `SIGNATURE_BASE_MAL_RANSOM_Lockbit_Apr23_1` |
| programe (`Program Files`) | 1792 | 1 | `libstdc++-6.dll` din Git, prinsă de `MALPEDIA_Win_Bqtlock_Auto` |
| instalatoare | 49 | 0 | – |
| scripturi | 986 | 27 | toate `.js`, prin indicatorii structurali; 0 din 158 de `.ps1` |

Nicio scanare n-a eșuat. Separat, patru fișiere mari au măsurat timpul: cel de
713 MiB a durat 38 s cu totul. Unul dintre ele, `Discord.exe` (479 MiB), a ieșit
`malițios` prin `CAPE_Bumblebee`.

**Proba a servit doar la predicții.** Motorul, ponderile, `θ` și rulesetul au
rămas cum erau. Regulile cu alarme false văzute aici nu se scot: ar însemna să
ajustăm oracolul după rezultate.

## 6. Predicțiile, la `θ = 10`

| Ce | Câte `malițios` | Intervalul așteptat |
|---|---|---|
| malițioase, PE (138) | 60 | 40–85 |
| malițioase, alte formate (192) | 50 | 25–85 |
| **toate malițioasele (330)** | **110** | **70–165** |
| **din RDS (575)** | **0** | **0–2** |
| toate benignele (1164) | 1 | 0–8 |
| **`N`**, adică toate cele date `malițios` | 111 | 70–173 |

| Ce | Câte | Intervalul așteptat |
|---|---|---|
| scanări nereușite (1494) | 0 | 0–3 |

**Cum au fost estimate:**
- **Malițioasele: judecată, nu calcul.** Doar 78 din 330 au numele familiei în
  numele vreunei reguli din ruleset (45 dintre ele sunt PE). La celelalte contează
  regulile generale și structura. La 51 de mostre decide doar YARA: la `lnk`
  (21), `msi` (16), arhive (11) și fișierele de alt fel (3), structura nu poate
  ajunge la `θ` cât timp extensia corespunde.
- **RDS:** rata din probă, 1 din 2857, dă 0,2 fișiere din 575, adică o
  probabilitate de aproximativ 18% ca măcar unul să iasă `malițios`. Estimarea e
  fragilă: se sprijină pe un singur fișier.
- **Celelalte benigne:** tot din probă, cu un interval mai larg, fiindcă
  instalatoarele din ea sunt puține.
- **Scanările:** timpul din probă, dus la cel mai mare fișier, rămâne mult sub
  180 s.
- Intervalele sunt și ele judecăți, nu intervale de încredere.

Pentru `θ = 5` și `θ = 15` nu facem predicții.

**Ce ar însemna:** cu `N` în jur de 110, zero ratări mărginește rata sub 2,7%.
„Sub 1%” cere `N` ≥ 300, deci **nu ne așteptăm să-l putem susține**. Intervalul
pentru `N` coboară și sub 100, pragul sub care nu mai susținem nimic despre rata
ratărilor. Atunci rămâne doar cifra pentru cele 575 din RDS.

## 7. Cum se citesc rezultatele

- **`N`** e numărul conținuturilor date `malițios` la `θ = 10`, oricare le-ar fi
  eticheta. Se arată și împărțit pe etichete. Dacă `N` < 100, nu susținem nimic
  despre rata ratărilor (`METRICS.md` §4.3). Limita `3/N` se folosește doar la
  zero ratări.
- **Criteriul 4** se judecă la punctul declarat, `α = 1` cu banda `t0-min-1`
  (`PROTOCOL.md` §4.3). Acolo, ratările pot veni doar din cele 575 de conținuturi
  închise la T0 prin RDS. **Dacă oracolul dă `malițios` măcar unul, criteriul 4
  nu e îndeplinit de `t0-min-1`,** chiar dacă fișierul e legitim și greșește
  oracolul. Se raportează câte din 575, cu interval Wilson de 95%, regula care a
  marcat fiecare fișier și ce fișier e. `t0-min-1-strict` apare alături, dar nu
  îl înlocuiește.
- **Un conținut cu `analysis_failed`** intră la `fără referință`, cu motivul lui.
  Rezultatul se dă și în cazul defavorabil, ca și cum toate ar fi ratări.
- **Mostrele neviabile** intră în `N` doar dacă oracolul le dă `malițios`.
- **Tabelele de context:** verdictul față de etichetă, pe strat și pe familia din
  conținut; câte vin din YARA și câte doar din structură; `θ = 5` și `θ = 15`.
- **Dacă YARA prinde puține mostre care nu sunt PE,** se raportează ca limită a
  oracolului. Rulesetul nu se schimbă și nu se completează după ce s-a văzut
  cifra.

## 8. Limitele, declarate dinainte

- **Oracolul nu e adevărul.** Poate rata malware și poate marca fișiere legitime.
- **Regulile pot fi scrise chiar pe unele mostre.** Rulesetul e mai vechi decât
  corpusul, dar o parte din mostre erau publice dinainte. Câte prinde oracolul
  aici nu spune câte ar prinde la malware nou.
- **Corpusul nu e un eșantion aleator** din tot malware-ul sau din tot software-ul
  legitim, deci limitele sunt valabile pentru fișiere ca acestea.
- **Formatul aproape separă etichetele:** benignele sunt 89% PE, malițioasele 42%.
  Comparația cu etichetele trebuie citită cu asta în minte.
- **Indicatorii structurali** sunt euristici cunoscute, ușor de ocolit, iar o
  parte din praguri sunt judecăți, marcate ca atare în `params.py`.
- **Proba vine de pe un singur calculator** și nu spune nimic despre malware.

## 9. Oprirea

1. **Amprente diferite** de cele de aici: scriptul nu pornește.
2. **O condiție de la secțiunea 2 pe care scriptul n-o verifică** s-a schimbat:
   rularea nu începe până nu e refăcută.
3. **Rulare întreruptă** (pană, disc plin): se reia identic și se declară. Tabelul
   se scrie doar la sfârșit, întreg, deci nu rămân verdicte parțiale.
4. **Mai mult de 15 scanări nereușite** (1% din 1494): verdictele nu se folosesc
   până nu se află cauza. Dacă trebuie schimbat motorul sau limita de timp,
   urmează versiunea 3 a motorului și o pre-înregistrare nouă, `oracol-2`, iar
   prima rulare rămâne publicată.
5. **O eroare a motorului** oprește rularea. Corectura se tratează ca la punctul 4.
6. **A doua rulare completă** trebuie să dea exact același tabel, octet cu octet.
   Dacă diferă, verdictele nu se folosesc până nu se află cauza.

Un număr mai mic de scanări nereușite nu oprește nimic: fiecare intră la
`fără referință` (`METRICS.md` §4.2).

**Un rezultat neplăcut nu e motiv de oprire.** Dacă oracolul prinde puține mostre
sau marchează un fișier din RDS, se publică așa.

## 10. Rularea

Din `edr-server`, pe gazda unde stau fișierele, cu parola arhivelor în variabila
de mediu `EDR_SAMPLES_PASSWORD`. Mostrele se despachetează doar în memorie.

Înainte: commit-ul acestui fișier e împins; `git diff --quiet 8a21a5c -- app pdp
rules measurements/oracol.py` nu găsește nimic; `pip freeze` se potrivește cu
fișierele de cerințe.

```
.venv\Scripts\python.exe -m measurements.oracol --preregistration measurements/oracol-1.md --manifest ..\Malware_Lab\Manifest\manifest.csv --extensions measurements/oracol-1-extensii.csv --sources <tabelul căilor, local> --output measurements/oracol-1-verdicte.csv
```

A doua rulare folosește aceeași comandă, pe aceeași gazdă, cu ieșirea în afara
repo-ului, iar cele două tabele se compară prin SHA-256. Verdictele se comit doar
după ce coincid.

Tabelul căilor rămâne pe gazdă, fiindcă îi descrie discurile. Regulile YARA nu se
redistribuie: se refac din arhiva publică, cu `rules/ruleset.py`.
