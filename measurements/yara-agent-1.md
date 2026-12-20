# YARA pe agent, ca termen de comparație: pre-înregistrarea

În protocolul de azi, regulile YARA rulează doar pe server. De aceea, la `α = 1`,
un fișier necunoscut nu se poate închide `nedetectat` fără să plece întreg
([`putere-1-rezultate.md`](putere-1-rezultate.md), secțiunea 3). Testul măsoară
alternativa: agentul rulează el regulile și trimite doar numele celor potrivite.

**E o comparație, nu o schimbare de protocol.** Oricum ar ieși, scara, contractele
și agentul rămân cum sunt. Dacă YARA ar trebui să ajungă pe agent e o hotărâre
separată.

Fișierul acesta fixează ce se compară, cum și când ne oprim. E comis și împins
**înainte** de rulare.

## 1. Ce se măsoară

| # | Întrebarea | Cum se răspunde |
|---|---|---|
| Î1 | Câți octeți pleacă în fiecare variantă? | bilanțul, din tabele publice |
| Î2 | Dacă serverul cere și dovada unei potriviri, îi ajung câteva bucăți din fișier? | regulile rulate doar pe bucățile cerute (secțiunea 3) |
| Î3 | Cât costă pe endpoint, ca timp și memorie? | scanarea, cronometrată lângă munca pe care agentul o are oricum |
| Î4 | Cum stau cele cinci criterii de infirmare în fiecare variantă? | proiecție pe ordinea reală a evenimentelor |

## 2. Variantele

Toate au aceeași bandă la T0, același motor, aceleași reguli, `θ = 10` și `α = 1`.

| Varianta | Ce trimite agentul la T1 | Ce urmează |
|---|---|---|
| `azi` | vectorul | ce nu se închide urcă întreg la T3 |
| `yara-verdict` | vectorul și numele regulilor potrivite | nimic: scorul e complet, deci totul se închide la T1 |
| `yara-dovada-t3` | la fel | pentru un `malițios` dat de YARA, serverul cere fișierul întreg |
| `yara-dovada-t2` | la fel | pentru același `malițios`, serverul cere întâi bucățile din jurul potrivirii |

Dovada se cere doar când structura singură nu ajunge la `θ`. Un `malițios` dat de
structură se închide la T1 în toate variantele, ca azi.

Un `nedetectat` nu poate avea dovadă: ca să arăți că o regulă nu se potrivește
nicăieri, trebuie să arăți tot fișierul. În variantele cu YARA pe agent, el rămâne
o afirmație a agentului (secțiunea 8).

## 3. Dovada unei potriviri

- **Ce regulă.** Agentul trimite, lângă numele fiecărei reguli potrivite, câți
  octeți ar avea dovada ei, cu tot cu poziții. Serverul o alege pe cea mai mică
  dintre regulile timpurii (`PROTOCOL.md` §3.1); la egalitate, prima în ordinea
  alfabetică. Ajunge orice regulă timpurie dovedită pe bucățile primite, fiindcă
  motorul vede regulile YARA ca pe un singur grup (§3.3).
- **Ce bucăți.** Începutul fișierului și fiecare apariție a fiecărui șir al regulii,
  cu doi octeți de fiecare parte, cât cere §3.1. Începutul e regiunea `headers` din
  `PROTOCOL.md` §2.3; unde familia n-o are sau structura nu se poate citi, primii
  512 octeți. Bucățile care se ating sau se suprapun se lipesc.
- **Când e dovedită.** Serverul pune bucățile la locul lor, cu zerouri în rest, și
  rulează regulile. Potrivirea contează doar dacă toate aparițiile și toate
  citirile stau în octeții primiți, adică exact verificarea T2 de azi.
- **Când se trece direct la T3:** fișierul are cel mult 64 KiB, cea mai mică dovadă
  trece de 64 KiB, cu tot cu poziții, sau nicio regulă potrivită nu e timpurie. Dacă
  bucățile au fost trimise, dar nu dovedesc, se plătesc și ele, și fișierul.

**Costurile:**

| Cererea | Octeți |
|---|---|
| T1 | 1024, cu tot cu vector și reguli; dacă nu încap, câți octeți au: vectorul, numele și câte 4 octeți pentru mărimea fiecărei dovezi |
| T2 | 1024, plus bucățile, plus 16 pentru fiecare bucată (poziția și lungimea) |
| T3 | fișierul întreg |

**Criteriul pentru Î2** e cel din `PROTOCOL.md` §2.4, aplicat pe `yara-dovada-t2`
față de `yara-dovada-t3`: T2 are putere dacă dovedește cel puțin o potrivire și
trimite mai puțini octeți, și după ce cel mai mare fișier dovedit de ea e scos din
amândouă. Se judecă pe brațul rece; cel semiînzestrat se raportează alături.

## 4. Timpul și memoria

Pentru fiecare conținut, cu fișierul deja în memorie, se cronometrează separat:

1. SHA-256, pe care agentul îl calculează și azi;
2. vectorul T1, cu `pdp`;
3. scanarea YARA cu toate regulile.

Primele două sunt munca agentului în varianta `azi`, deci termenul de comparație. Se
lucrează pe un singur fir, fără altă sarcină pe gazdă. Citirea de pe disc,
despachetarea mostrelor și alcătuirea dovezii nu se cronometrează.

**Ce se raportează**, pe fiecare rulare: totalul celor trei timpi, de câte ori
costă YARA cât primele două împreună, viteza scanării, mediana și cea mai lentă
scanare. Se dau pe toate cele 919 conținuturi, pe dispoziție și pe endpoint. Un
conținut e numărat la cel mult două endpoint-uri: primul pe care apare și al
doilea, care îi confirmă verdictul (`PROTOCOL.md` §5.2).

Se mai notează, la fiecare rulare, cât durează încărcarea regulilor (citirea,
verificarea amprentei și compilarea), cu cât crește memoria privată a procesului
după ea și ce mărime au regulile, ca text.

**Nu există un prag de „acceptabil”.** Nu am o sursă pentru el, deci cifrele se dau
fără verdict.

## 5. Condițiile

| Ce | Valoarea |
|---|---|
| versiunea motorului | 2 |
| amprenta codului motorului | `ff93ee5eeff153818b8e03baa9277925887fb47c1f1933b54beb56a48d9f53bb` |
| amprenta rulesetului | `4029e63457f5e7acfd2f93a9155649ebeaf9bd06e29712c031c4ecfd0738c718` |
| reguli timpurii | 4373 din 4730 |
| YARA | `yara-python` 4.5.4, limita unei scanări 180 s |
| interpretorul | Python 3.12.10, 64 de biți |
| bibliotecile | cele fixate în `requirements-dev.txt` și `requirements.txt`, la `36f49c6` |
| gazda | Windows 10 Pro 22H2, build 19045, aceeași ca la `oracol-1` și `putere-1` |
| procesorul și memoria gazdei | Intel Core i7-7700, 4 nuclee și 8 fire; 16 GB |

Codul testului nu intră în amprenta motorului, deci se numește separat. Amprentele
sunt SHA-256, cu LF:

| Fișierul | Ce face | Amprenta |
|---|---|---|
| [`yara_agent.py`](yara_agent.py) | scanează, cronometrează și alcătuiește dovezile | `fedf61472405c3cf4ecc68edaaf94aec719d911d52042357cfea207d8c3255a5` |
| [`yara_agent_bilant.py`](yara_agent_bilant.py) | face bilanțul, din tabele | `0718334432395807a6f064d7a9eb3b1f5a627b843452587b4daed7f317c8cca7` |
| [`regiuni.py`](regiuni.py) | taie regiunea `headers` | `815e1a822438d6b9ab4a8c5ba29c4653de1d404982e79540bb0f4a7593d76c47` |
| [`oracol.py`](oracol.py), [`putere.py`](putere.py), [`putere_bilant.py`](putere_bilant.py) | citirea tabelelor, banda de la T0, costul unei cereri | `4e6a6d29b0c0f5a826631f09cf71d7ce2c743269f7a0eaa2b816669df7e30765`, `8aaec7a1f26d46e1f275230a23496d9852918edf1f91cdddd5778c5767916cd8`, `feebbd763f8f30d42c1b104c9ad8292f4a2649911b9afcd6e719b423097ce314` |

| Datele | Amprenta |
|---|---|
| manifestul, SHA-256 | `f8cbfb85b1b28c67baf496bf56860ddbac41b93d18a61cce29afde0a26683490` |
| [`oracol-1-extensii.csv`](oracol-1-extensii.csv), cu LF | `66437a29042cae9b3a5b28d9378e0bfc6902ae8382d66834e7a5b3a6c612a747` |
| [`oracol-1-verdicte.csv`](oracol-1-verdicte.csv), cu LF | `7e83172dc09fcc381b9db8d101233424e54f7af80be41033d510d8214b3321a4` |
| evenimentele lui `masuratoare-2.5-parc-esalonat-r2`, SHA-256 | `6f7d508d49d5f92f5652ce7c88ed1668cfa0aff23074d0b2011596e8ae2cc0a6` |

Se scanează cele 919 conținuturi care trec de T0 în brațul rece. Exportul
evenimentelor conține căi de pe endpoint-uri, deci rămâne pe gazdă. Din el se
publică doar pe care dintre cele cinci endpoint-uri a fost văzut fiecare conținut.

**Ce se publică:**

| Tabelul | Ce conține |
|---|---|
| `yara-agent-1-dovezi.csv` | regulile potrivite, dovada cerută, octeții ei și dacă a ajuns |
| `yara-agent-1-timpi.csv` și `-timpi-2.csv` | cei trei timpi, pe fiecare conținut, la cele două rulări |
| `yara-agent-1-incarcare.csv` și `-incarcare-2.csv` | încărcarea, memoria și mărimea regulilor, la cele două rulări |
| `yara-agent-1-vederi.csv` | dispoziția și mărimea fiecărui conținut și endpoint-urile pe care a apărut, numerotate de la 1 |
| `yara-agent-1-bilant.csv` | octeții fiecărei variante, pe braț și pe endpoint |
| `yara-agent-1-rezultate.md` | concluzia |

## 6. Ce se știa înainte

**Testul vine după un rezultat văzut.** A fost gândit după `putere-1`, pe același
corpus. Nu poate fi citit ca o ipoteză confirmată pe date noi.

**Ce e hotărât deja prin construcție sau din tabelele publicate:**
- varianta `azi` e calculată toată în `putere-1-bilant.csv`: 29.898.572.656 octeți în
  brațul rece;
- `yara-verdict` nu trimite niciun octet de conținut, iar verdictele ei sunt ale
  oracolului: e același cod, pe aceiași octeți. În brațul rece are 941.056 de
  octeți, adică 919 cereri T1;
- regulile YARA se potrivesc pe 37 din cele 919 conținuturi, toate `malițios`. La 3
  ajungea structura, deci dovada se cere pentru 34;
- dintre cele 34, 16 au cel mult 64 KiB (0,33 MiB în total) și merg direct la T3. La
  fel 3 mai mari, prinse doar de reguli care nu sunt timpurii (11,87 MiB). Pentru
  T2 rămân cel mult **15 conținuturi**, cu 24,81 MiB: 13 PE-uri, un `msi` și un
  `ps1`;
- `yara-dovada-t3` are deci 39.745.940 de octeți în brațul rece: cele 34 de fișiere
  și cererile T1;
- **criteriul 1 pică în toate variantele cu YARA pe agent.** El cere ca peste T1 să
  treacă cel puțin 100 de conținuturi (`METRICS.md` §3.7), iar aici trec cel mult
  34;
- **criteriile 4 și 5 nu pot pica aici.** Deasupra lui T0 verdictele sunt ale
  oracolului, oracolul nu marchează niciun fișier din RDS, iar agenții permit T3,
  deci nimeni nu se abține.

**Ce s-a calculat pe 16 decembrie, după `putere-1`,** fără să fie publicat: în
varianta `azi`, 865 de conținuturi trec de T1. Conținutul trimis e 21,63% din
încărcarea fiecărui fișier la fiecare vedere, dar 97,56% din cea care trimite
fiecare conținut o singură dată. Primul endpoint trimite 25,40 GiB, iar următoarele
patru între 0,58 și 0,63 GiB. Pe 17 decembrie, codul de aici a dat aceleași cifre
din tabelele publicate și din evenimente; mostrele nu au fost citite.

**Ce s-a probat:**
- pe cele 589 de conținuturi necunoscute din corpus, toate benigne, scanarea YARA
  a mers cu circa 67 MiB/s pe fir, cu trei fire deodată, fără nicio potrivire;
- varianta în care agentul primește doar fragmente din reguli, nu regulile, a fost
  încercată pe 104 fișiere din afara corpusului și abandonată: la fiecare fișier
  rămâneau cel puțin 41 de reguli care s-ar fi putut potrivi;
- codul dovezilor a rulat pe fișiere construite din șirurile unei părți din reguli,
  nu pe corpus: 1044 de dovezi, toate confirmate, cu mediana de 629 de octeți. Pe
  fișiere făcute din chiar șirurile regulii, dovada mică era de așteptat;
- pe trei fișiere de sistem ale gazdei, între 0,2 și 23 MB, scanarea YARA a durat mai
  puțin decât vectorul T1, de exemplu 0,94 s față de 1,34 s. Încărcarea regulilor a
  durat circa o secundă și a ocupat 46 MiB.

**Ce nu se știe:** câte din cele 15 dovezi ajung și cât au, timpii pe corpus și
raportul lor față de munca de azi a agentului.

## 7. Fără predicții, și cum se citesc rezultatele

Ca la `putere-1`, testul nu are cifre prezise. Citirea e fixată acum:

- **Nicio variantă nu „câștigă”.** Rezultatul e un tabel cu ce plătește fiecare:
  octeți, muncă pe endpoint și încredere în agent.
- **Dacă T2 are putere în `yara-dovada-t2`,** înseamnă că bucățile din jurul unei
  potriviri pot ține locul fișierului. Nu readuce T2 pe scara de azi: fără reguli
  pe agent, nimeni nu știe ce bucăți să ceară.
- **Dacă nu are,** T2 nu are rol nici aici, și se scrie la fel de deschis.
- **Criteriile** se raportează pe fiecare variantă, cu pragurile din `METRICS.md`
  neschimbate. Sunt o proiecție offline, nu rularea care le judecă.

## 8. Limitele, declarate dinainte

- **Garanția se mută de la server la agent.** Azi, la `α = 1`, un `nedetectat` vine
  dintr-un fișier pe care serverul l-a primit și verificat. Cu YARA pe agent vine
  din afirmația lui, iar un agent compromis poate spune „nimic”.
- **Nici dovada de la T2 nu apără de un agent care minte.** Serverul nu poate
  verifica că bucățile vin din fișierul cu acel SHA-256 (`PROTOCOL.md` §10). Dovada
  prinde o greșeală, de exemplu alte reguli pe agent, și îi arată unui analist ce
  s-a potrivit.
- **Confirmările nu intră în bilanțul de octeți,** doar în timpii pe endpoint. Un
  verdict dat la T1 cere încă un agent (`PROTOCOL.md` §5.2), iar 593 din cele 919
  conținuturi apar pe cel puțin două endpoint-uri.
- **Distribuirea regulilor nu intră în bilanț:** circa 7 MB de text pentru fiecare
  endpoint, la fiecare versiune. La reguli noi, fișierele ar trebui scanate din
  nou.
- **Memoria din timpul scanării nu se măsoară separat,** ci doar cea ocupată de
  regulile compilate.
- **Timpii sunt ai gazdei,** nu ai unui endpoint. Raportul față de munca de azi se
  mută mai bine pe altă mașină decât secundele, dar nici el nu e garantat.
- **Agentul cu YARA nu există.** Se măsoară ce ar face, cu același cod de scanare ca
  al serverului.
- **`N` e mic:** cel mult 15 dovezi la T2. Niciun procent din ele nu se poate
  generaliza.

## 9. Oprirea

1. **Amprente diferite** de cele de aici: scripturile nu pornesc.
2. **O condiție pe care scripturile n-o verifică** s-a schimbat: rularea nu începe
   până nu e refăcută.
3. **Altă listă de reguli potrivite decât a oracolului,** pe oricare conținut:
   înseamnă un defect, iar tabelele nu se scriu. La fel dacă la T2 se dovedește o
   regulă pe care fișierul întreg n-o are.
4. **O scanare nereușită:** conținutul pe care structura nu-l închide urcă la T3 în
   variantele cu YARA, iar cauza se raportează. La mai mult de 9 (1% din 919),
   bilanțul nu se folosește până nu se află de ce.
5. **Alt număr de rânduri** decât 919, respectiv 1494 la vederi: la fel.
6. **Rulare întreruptă:** se reia de la început și se declară.
7. **A doua rulare completă** trebuie să dea aceleași tabele pentru dovezi, vederi și
   bilanț, octet cu octet. Timpii nu pot fi identici: se publică amândouă rulările.
   Dacă totalul YARA diferă cu peste 20% între ele, se caută cauza și se mai face o
   rulare, declarată. Pragul e o judecată.

Punctele 1 și 3 le verifică scripturile. Celelalte se verifică de mână, iar
rezultatele spun cum au ieșit.

Orice corectură după rulare cere o pre-înregistrare nouă, `yara-agent-2`, iar prima
rulare rămâne publicată. **Un rezultat neplăcut nu e motiv de oprire.**

## 10. Rularea

Din `edr-server`, pe gazda unde stau fișierele, cu parola arhivelor în variabila de
mediu `EDR_SAMPLES_PASSWORD`. Mostrele se despachetează doar în memorie.

Înainte: commit-ul acestui fișier e împins; `git diff --quiet 36f49c6 -- app/analysis
pdp rules` nu găsește nimic; `pip freeze` se potrivește cu fișierele de cerințe; pe
gazdă nu rulează altceva care ocupă procesorul.

```
.venv\Scripts\python.exe -m measurements.yara_agent --preregistration measurements/yara-agent-1.md --manifest ..\Malware_Lab\Manifest\manifest.csv --extensions measurements/oracol-1-extensii.csv --sources <tabelul căilor, local> --events <exportul evenimentelor, local> --verdicts measurements/oracol-1-verdicte.csv --output-prefix measurements/yara-agent-1

.venv\Scripts\python.exe -m measurements.yara_agent_bilant --preregistration measurements/yara-agent-1.md --verdicts measurements/oracol-1-verdicte.csv --proofs measurements/yara-agent-1-dovezi.csv --views measurements/yara-agent-1-vederi.csv --output measurements/yara-agent-1-bilant.csv --timings measurements/yara-agent-1-timpi.csv
```

A doua rulare folosește aceleași comenzi, cu ieșirile în afara repo-ului. Tabelele
pentru dovezi, vederi și bilanț se compară prin SHA-256. Timpii și încărcarea din ea se
copiază în repo ca `yara-agent-1-timpi-2.csv` și `yara-agent-1-incarcare-2.csv`, iar
`--timings` primește amândouă tabelele și spune cât diferă. Bilanțul și rezumatul
timpilor se pot reface de oricine, fără corpus și fără regulile YARA.
