# Calibrarea entropiei: pre-înregistrarea

Pragul indicatorului `pe_entropie_sectiune` (maximul entropiei pe secțiune,
`section_entropy_max` din vectorul T1) se alege dintr-un experiment propriu.
Experimentul folosește programe benigne de pe o singură gazdă și variante ale
lor, împachetate cu UPX sau transformate simulat. Nu se rulează niciun malware.
Fișierul acesta e comis și împins **înainte** de rulare. Rezultatele vor sta în
`calibrare-entropie-rezultate.md`.

Rularea nu trece prin server, deci eticheta `calibrare-entropie` numește doar
acest fișier și fișierul de rezultate.

## 1. Ce se măsoară

| # | Întrebarea | Ce decide |
|---|---|---|
| Î1 | Câte programe benigne aprinde `section_entropy_max ≥ T`, pentru T ∈ {6800, 7000, 7200, 7500}? | pragul T |
| Î2 | Câte fișiere împachetate sau criptate prinde același prag? | pragul T |
| Î3 | Pe fișierele împachetate sau criptate, de câte ori entropia e singurul membru aprins al grupului `pe_ambalat`? | cât valorează indicatorul peste ceilalți membri |
| Î4 | Maximul pe blocuri de 256 B prinde ce ratează maximul pe secțiune? | dacă intră o regulă pe blocuri (schema 2) |
| Î5 | Cât conținut nenul stă în afara secțiunilor și dacă blocurile de acolo ar aprinde? | o limită declarată |
| Î6 | Regula cu două condiții atribuită lui Lyda și Hamrock (`entropy ≥ 6677` și maximul ≥ 7199) ratează ca la Zhong et al.? | abandonarea ei |

Entropia e în miimi de bit pe octet, trunchiată, calculată de `pdp` cu
log2 în virgulă fixă. Un prag se aplică cu `≥`. Proporțiile se dau cu interval
Wilson de 95%.

## 2. Seturile

| Setul | Ce e |
|---|---|
| **B** | `.exe` și `.dll` native din `C:\Program Files`, `C:\Program Files (x86)` și `C:\Windows\System32`, recunoscute ca PE de `pdp`, deduplicate după SHA-256, fără nimic din manifestul corpusului și fără B-amb |
| **B-net** | fișierele .NET din aceeași colectare, raportate separat |
| **B-amb** | fișierele din B la care se aprinde deja numele de secțiune al unui ambalator; scoase din B și raportate separat |
| **P-upx** | eșantionul de 600 de `.exe` native, împachetat cu UPX 5.3.0, o dată cu `-9` și o dată cu `--lzma`, **fără `--force`**. Refuzurile se raportează ca rezultat, iar recall-ul se calculează doar pe fișierele împachetate cu succes și verificate cu `upx -t` |
| **S-cript** | același eșantion, cu secțiunea de cod înlocuită de un flux pseudo-aleator (SHA-256 în mod contor, prin XOR) |
| **S-mic** | fișierele din eșantion cu secțiunea de cod de cel puțin 64 KiB, cu doar 4 KiB criptați la mijlocul ei |
| **L** | secțiunea de cod transformată ca la Mantovani et al. (NDSS 2020): XOR cu cheie de 1–4 octeți, base64 pe primele trei sferturi, octetul 0x64 intercalat. Arată limita măsurii; nu calibrează |
| **O** | eșantionul, cu 64 KiB pseudo-aleatori adăugați ca overlay |

S, L și O se fac în memorie și nu ajung pe disc. Nu mai sunt programe
funcționale: entropia depinde doar de octeți.

## 3. Condițiile

| Ce | Valoarea |
|---|---|
| codul experimentului | `ZiGabiZi/Malware_Lab`, commit `17912608cbead34143debaa2adb29a45de7a72c3`, `Calibrare_Entropie.py` |
| codul măsurat (`pdp`) | `ZiGabiZi/edr-agent`, commit `3190ea28cb6963226479f5bb6c1402f8d2fc0109` |
| interpretorul | Python 3.14.6 (`tags/v3.14.6:c63aec6`), 64 de biți, venv-ul lui `edr-agent` |
| bibliotecile | `pefile` 2024.8.26, `signify` 0.9.3, `olefile` 0.47 |
| UPX | 5.3.0, `upx-5.3.0-win64.zip` de la `github.com/upx/upx/releases`, SHA-256 `d127996c76615e431be810e9c8d2910dbe3dd400600c5c0c50276fc5a17a9705` (identic cu cel publicat de GitHub). `upx.exe`: SHA-256 `ff30a651c9e41a2bbb363825fac9e7e23d92871c1ac82813a264e3b8d1cd302b`; scriptul refuză orice alt binar |
| gazda | Windows 10 Pro 22H2, build 19045.7727 |

## 4. Corpusul și B

Corpusul nu se măsoară. Manifestul se citește doar pe coloana `sha256`, ca
să se scoată din B fișierele comune.

| Ce | Valoarea |
|---|---|
| manifestul, SHA-256 | `f8cbfb85b1b28c67baf496bf56860ddbac41b93d18a61cce29afde0a26683490` |
| B la colectare (3 decembrie 2026) | 9251 de fișiere: 8144 native și 1107 .NET, 13 254 MiB; 140 de fișiere comune cu corpusul au fost scoase |
| amprenta lui B | `14a7c57fa3db326634fe1c1aa64db38365a713c917a0304e0461e6403219b366`, adică SHA-256 al celor 9251 de SHA-256 sortate, câte unul pe linie, fiecare urmat de `\n` |

Căile rămân pe gazdă, fiindcă arată numele utilizatorului și programele
instalate. Se publică doar SHA-256, setul, mărimea și măsurile.

## 5. Eșantionul

- **Sămânța: 20261203.** Eșantionul e ales cu `random.sample` din `.exe`-urile
  native din B, în ordinea SHA-256. Sunt 1465 de candidați eligibili după
  excluderea celor 10 fișiere văzute (secțiunea 6).
- `random.sample` nu garantează același rezultat pe alte versiuni de Python,
  deci **eșantionul e lista, nu sămânța:** cele 600 de SHA-256 sunt în
  [`calibrare-entropie-esantion.txt`](calibrare-entropie-esantion.txt),
  sortate, câte unul pe linie. SHA-256 al fișierului, în forma din repo (cu LF), e
  `55ca9c795c396e4c1cafb012cfcb2fc2247cd5000ff46d59b8f5686836c0a327`.
- Mărimea totală a eșantionului: 1441 MiB.
- Pe eșantion nu s-a măsurat nimic: lista e scoasă doar din `benigne.csv`.

## 6. Ce s-a văzut înainte

**Proba, pe 10 fișiere** (sămânța 1). Pe ele s-au rulat toate subcomenzile,
ca să verificăm codul pe date reale. Valorile lor sunt văzute, deci se exclud
din eșantion:

```
1559876bf7e0e828070b66dbdd318383389ce60f37117827e417c567d845fc82
27cc32613af2fc74ecfc03ec0ae47ab1f4164ba85b6cfce917ba81b4b25e2f4c
2d0d68763854d37568c9dacd3fbdd0a1b02bb50c83192e39542224bb777e083d
5b86f9c50ea65d80beb33ba795d990cae58d4c0feb9a731ba27793516c441d7b
8c054ea9741442fd5f1532d0b643f18687bf1a7f00d104491498959475b17efd
a53f772e4ffce53135010fdd3039e5ac3ad776e75a09568fc589494eaf287e9c
ac12a4c60b0c1ba56de562249729e5e1ef747c322eec7a5b7ca8c1e4ed3e2fd7
b3e809eec1c2e0a134c1db8b45cb56d86a8f3cdac63e8f16958e1321fb1ea22a
cc8fe7e5cc2225f6f3e2237420fa9a018b6fbbe58d7c664aa70c2fb3c938b440
e62071aa18768dd88acaf97fa7b1f2fec9fcce89736c1ee9a800699328d196ea
```

Ce a arătat proba:

| Ce | Pe probă |
|---|---|
| originalele, maximul pe secțiune | 5219 – 6587 |
| UPX | 5 din 10 refuzate (4 cu Control Flow Guard, unul cu verificarea integrității); împachetatele, 7697 – 7986 |
| S-cript | 7944 – 7998 |
| S-mic (4 fișiere) | secțiunea 0 din 4 peste 7000; blocul 4 din 4 |
| blocurile de 256 B cu date comprimate sau criptate | 7154 – 7352 |
| blocurile benigne | un fișier are în `.rdata` două blocuri peste 7500 (cel mai mare 7796) și unul de 7187: tabele, mai uniforme decât datele aleatoare |
| regula cu două condiții | prinde 12 din 20 de fișiere P-upx și S-cript; maximul singur, 20 din 20 |

**Cifrele din surse** au fost citite înainte, deci au influențat predicțiile:
Lyda și Hamrock (revista IEEE Security & Privacy, 2007, prin prezentarea lui
K. Chu, nu în original),
Mantovani et al. (NDSS 2020), Ugarte-Pedrero et al. (IEEE S&P 2015), Zhong et
al. (arXiv 2605.25923, preprint) și OALabs (2022, blog).

## 7. Regula de decizie

Cifrele sunt constante în `Calibrare_Entropie.py` la commit-ul de la secțiunea 3.
Subcomanda `tabele` aplică regula și scrie verdictul (tabelele 7 și 8).

P-upx ∪ S-cript se numără pe rânduri: un fișier împachetat cu succes intră o
dată cu `-9` și o dată cu `--lzma`, iar fiecare fișier intră o dată în S-cript.
„Alarmele false pe B” înseamnă B fără B-net și fără B-amb.

**Pragul T**, ales între 7000 și 7200:
1. rămân candidații care prind **cel puțin 95%** din P-upx ∪ S-cript;
2. dacă rămân amândoi, se alege **7200 doar dacă alarmele false pe B scad cu
   cel puțin 2 puncte procentuale** față de 7000. Altfel se alege **7000**,
   pragul cu sursă pe secțiuni (Mantovani et al.; Ugarte-Pedrero et al.);
3. dacă rămâne unul, acela; dacă nu rămâne niciunul, T rămâne nedecis și asta
   e rezultatul.

Pragul 7500 apare doar informativ.

**Regulile pe blocuri (schema 2)** se încearcă în ordine:
- **B1:** maximul pe blocurile valide de 256 B din secțiuni ≥ 7000;
- **B2:** același maxim, doar pe blocurile valide cu entropia sub 7500, ≥ 7000.

Un bloc e valid dacă cel puțin jumătate din octeții lui sunt nenuli. Pentru
fiecare regulă se ia regula combinată „secțiune ≥ T **sau** bloc”, la T ales.
Regula intră dacă:
- pe S-mic, numărând doar fișierele al căror original nu aprindea deja regula
  pe blocuri, prinde cu **cel puțin 50 de puncte procentuale** mai mult decât
  secțiunea singură;
- pe B, alarmele false cresc cu **cel mult 5 puncte procentuale** față de
  secțiunea singură.

Intră prima regulă care trece. Dacă nu trece niciuna, **schema rămâne 1**.
Ambele limite sunt incluse. Un set gol (niciun fișier atribuibil în S-mic sau
B gol) nu trece. Dacă T e nedecis, nici schema nu se decide.

Regula cu două condiții (Î6) nu e o candidată: tabelul ei arată doar cât
ratează.

## 8. Predicțiile

| Setul | Ce aștept |
|---|---|
| B, la 7000 | 10–40% aprinse, mai ales din `.rsrc` (OALabs: 9 din 25 la pragul 7) |
| B, la 7200 | mai puține decât la 7000, dar diferența nu poate fi prezisă din probă |
| B-net | nu prezic direcția: la .NET, entropia nu urmează împachetarea (OALabs), deci se raportează doar separat |
| P-upx | ~50% refuzuri, mai ales din cauza Control Flow Guard; la cele împachetate, ≥ 98% peste 7200 |
| S-cript | toate peste 7900 |
| P-upx ∪ S-cript | recall ≥ 95% la ambele praguri |
| S-mic | ~240 de fișiere. Secțiunea aprinde aproape doar unde originalul era deja aprins: cei 4 KiB criptați mută maximul cu cel mult ~120 de miimi (proba: 70 – 117). B1 prinde peste 90% din fișierele atribuibile |
| L | XOR cu 1 octet neschimbat; XOR cu 4 octeți, majoritatea peste 7000, puține peste 7200; base64 și umplutura sub 6500 |
| O | secțiunile neschimbate; blocurile din afara secțiunilor peste 7000 la toate |
| grupul `pe_ambalat` | la UPX, entropia apare mereu cu alt membru; la S-cript, singură |
| regula cu două condiții | ratează o parte mare din P-upx ∪ S-cript (proba: 8 din 20) |
| B1 față de B2 | B2 scade alarmele false ale lui B1 doar parțial, fiindcă unele tabele din `.rdata` au blocuri între 7000 și 7500 |
| **decizia** | **T nu se poate prezice:** depinde de câte secțiuni benigne stau între 7000 și 7200, iar proba n-a avut niciuna. **Schema rămâne 1**, fiindcă tabelele benigne vor crește alarmele false cu mai mult de 5 puncte. Încrederea e mică: proba avea doar 10 fișiere în B |

## 9. Abaterile, declarate dinainte

- **P-upx are 600 de fișiere, nu 300,** fiindcă proba a arătat ~50% refuzuri
  din cauza Control Flow Guard. `--force` nu se folosește: ar produce fișiere
  pe care nimeni nu le-ar împacheta așa.
- **S-mic se ia din eșantion,** nu separat din B, ca să fie pe aceleași
  programe ca P-upx și S-cript.
- **B2 s-a născut din probă,** după ce singurul bloc benign peste 7500 a ieșit
  un tabel de caractere. De aceea cele 10 fișiere ale probei sunt excluse.
- **Ceilalți membri ai lui `pe_ambalat`** (secțiunea W+X, intrarea anormală,
  numele de ambalator, importurile minime) sunt citiți din biții vectorului
  după definiții provizorii. Î3 se reface cu motorul final.
- **Ambalatorii proprii ai malware-ului nu apar.** Recall-ul pe P-upx și
  S-cript e o limită superioară.
- **B vine de pe o singură gazdă cu Windows 10.** Proporția de alarme false
  are sens doar pentru software instalat obișnuit.
- **B e „presupus neîmpachetat”:** se verifică doar prin numele de ambalator și
  prin privirea de mână a celor 20 de valori extreme (tabelele 6a și 6b).
- **Eșantionul se alege din toate `.exe`-urile native,** deci poate conține și
  fișiere din B-amb. UPX refuză cel puțin pe cele deja împachetate cu UPX, iar
  în S, L și O ele rămân în seturi. Câte sunt se raportează; nu se știe dinainte,
  fiindcă pe eșantion nu s-a măsurat nimic.

## 10. Rularea

Din `Malware_Lab`, la commit-ul de la secțiunea 3, cu directorul de lucru
`D:\Calibrare_Entropie` (implicit):

```
..\edr-agent\.venv\Scripts\python.exe Calibrare_Entropie.py benigne --scrie
..\edr-agent\.venv\Scripts\python.exe Calibrare_Entropie.py upx --n 600 --samanta 20261203 --exclude D:\Calibrare_Entropie\upx-proba.csv --scrie
..\edr-agent\.venv\Scripts\python.exe Calibrare_Entropie.py transforma --n 600 --samanta 20261203 --exclude D:\Calibrare_Entropie\upx-proba.csv --scrie
.venv\Scripts\python.exe Calibrare_Entropie.py tabele --scrie
```

## 11. Oprirea

Rularea se oprește și nu se publică sub această etichetă dacă:
- `Calibrare_Entropie.py` diferă de cel de la commit-ul `1791260`, sau `pdp/`
  diferă de cel de la `3190ea2`, inclusiv prin modificări necomise. Se verifică
  înainte de rulare cu `git diff --quiet 1791260 -- Calibrare_Entropie.py` în
  `Malware_Lab` și `git diff --quiet 3190ea2 -- pdp` în `edr-agent`. Alte
  commit-uri în aceste repo-uri nu ating măsurarea, deci nu opresc rularea;
- versiunile de la secțiunea 3 (Python și biblioteci) s-au schimbat;
- mulțimea `sha256_original` din `upx.csv` sau `transformari.csv` diferă de lista
  din `calibrare-entropie-esantion.txt`;
- mai mult de 5% din B iese cu starea `schimbat` (fișiere actualizate de la
  colectare) sau `eroare_pdp`.

O corectură de cod după pre-înregistrare se face într-un commit nou. Ea se
declară în rezultate ca abatere, cu motivul, iar rularea se reia de la capăt.
