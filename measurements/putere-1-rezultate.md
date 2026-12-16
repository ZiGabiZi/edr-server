# Testul de putere: rezultatele

Rezultatele rulării pre-înregistrate în [`putere-1.md`](putere-1.md) (commit
`98f9d43`, împins înainte de rulare). Ce s-a trimis și ce s-a potrivit la T2,
câte un rând pe conținut, e în [`putere-1-regiuni.csv`](putere-1-regiuni.csv).
Bilanțul e în [`putere-1-bilant.csv`](putere-1-bilant.csv).

Cifrele se refac fără corpus, din aceste două tabele și din
[`oracol-1-verdicte.csv`](oracol-1-verdicte.csv). Doar împărțirea regulilor în
timpurii și T3, la secțiunea 4, cere și textul rulesetului.

## 1. Pe scurt

La punctul declarat (brațul rece, `θ = 10`, `α = 1`, plafonul T2 de 64 KiB):

| Treapta | Cereri | Închise | Octeți economisiți | Fără cel mai mare fișier închis | Putere |
|---|---|---|---|---|---|
| **T1** | 919 | 54 | **+54,56 MiB** | +35,12 MiB | **da: rămâne pe scară** |
| **T2** | 559 | 1 | **−23,14 MiB** | −24,05 MiB | **nu: iese din scara implicită** |

**Economia lui T1 e mică:** 0,19% din cei 27,90 GiB trimiși fără el. Criteriul
cere doar să fie pozitivă, deci T1 trece, dar la `α = 1` aproape toți octeții
pleacă oricum la T3 (secțiunea 3).

## 2. Rulările și criteriile de oprire

Două rulări complete, pe 16 decembrie 2026, pe aceeași gazdă. Prima și-a scris
tabelele la 15:44 și 15:45, a doua la 15:57 și 15:58, ora României.

| Criteriul (secțiunea 9 din pre-înregistrare) | Verificat |
|---|---|
| amprentele motorului, regulilor, tabelelor și scripturilor | de scripturi, la fiecare pornire |
| celelalte condiții | înaintea primei rulări: codul de la `dc31d01`, manifestul, Python, YARA, bibliotecile, Windows |
| nicio contrazicere cu oracolul | niciuna, pe toate cele 90 de rânduri ale bilanțului |
| cel mult 9 scanări nereușite | 0, la ambele plafoane |
| 919 rânduri | 919: 330 `known_malicious` și 589 `unknown` |
| a doua rulare dă aceleași tabele | da, octet cu octet |

| Tabelul | SHA-256, cu LF |
|---|---|
| `putere-1-regiuni.csv` | `9edab73b3fa8681db58e99a7f9bfa8e347e4609892af3886ffbb7ba12df6cf3a` |
| `putere-1-bilant.csv` | `eb26c0820e76cea97fc655bb2f4624bc7d7d0350b786c3b942aabcae773d953b` |

Nicio rulare întreruptă și nicio abatere de la pre-înregistrare. După rulări,
bilanțul a fost refăcut din tabele cu a doua implementare: toate cele 90 de
rânduri ies la fel.

## 3. T1 rămâne (Î1)

T1 închide 54 de conținuturi, toate `malițios` și după oracol: 48 de scripturi, 5
PE-uri și un `html`. Împreună au 55,46 MiB, iar cele 919 cereri costă 0,90 MiB.

- **Economia e concentrată.** Două PE-uri, de 19,44 și 14,75 MiB, fac 62% din
  octeții închiși. Fără amândouă, T1 tot economisește 20,37 MiB. Criteriul cerea
  doar scoaterea primului.
- **De ce e doar 0,19%.** La `α = 1`, motorul nu poate spune `nedetectat` înainte
  să vadă tot fișierul. Conținuturile date `nedetectat` de oracol au 99,68% din
  octeții brațului rece și urcă toate la T3. Nicio treaptă nu poate economisi la
  `α = 1` mai mult decât au cele 88 date `malițios`, adică 92,46 MiB. Din atât, T1
  aduce aproximativ 59%.
- **În brațul semiînzestrat** T1 nu închide nimic la `α = 1` și costă 0,58 MiB.
  Acolo, mostrele cunoscute s-au închis deja la T0.

## 4. T2 iese (Î2)

După T1 rămân deschise 865 de conținuturi. Dintre ele, 559 trec de 64 KiB și
primesc cerere. Regiunile și cererile costă 24,11 MiB. T2 închide un singur
conținut, un script `ps1` de 0,97 MiB (`6e737f6b…`), prins de
`SIGNATURE_BASE_SUSP_Reversed_Base64_Encoded_EXE`.

Ce s-a întâmplat cu cele 34 de conținuturi `malițios` pe care T1 nu le închide:

| Ce | Conținuturi |
|---|---|
| au cel mult 64 KiB, deci sar peste T2 | 16 |
| mai mari, prinse doar de reguli care cer tot fișierul | 3 |
| mai mari, cu o regulă timpurie, dar care nu se potrivește pe regiuni | 14 |
| **mai mari, închise de T2** | **1** |

Explicațiile de mai jos sunt scrise după rezultat:

- **Regulile caută în altă parte decât în regiuni.** La cele 14, regula se
  potrivește pe fișierul întreg, dar nu pe octeții trimiși. La 6 PE-uri dintre ele,
  toate regiunile la un loc au sub 4 KiB, dintr-un fișier de cel puțin 261 KiB:
  părțile numite în contract sunt mici, iar restul plafonului rămâne nefolosit.
- **Nici un T2 perfect n-ar fi trecut criteriul pe acest corpus.** Dacă ar fi
  închis toate cele 18 conținuturi mari, cu aceleași regiuni, ar fi economisit
  12,57 MiB. Fără cel mai mare, un `msi` de 12,83 MiB, ar fi pierdut 0,26 MiB.
  Deci nu doar regulile îl opresc: sunt prea puține conținuturi de închis față de
  cele 559 care plătesc regiuni. E o socoteală făcută după fapt, nu o parte din
  criteriu.
- **Nicio potrivire nu a fost nedovedită** și nicio scanare nu a eșuat, deci
  rezultatul nu vine din pierderi tehnice.

## 5. Contextul

Tabelele de aici nu intră în criteriu și nu schimbă răspunsul.

### Frontiera lui `α` (Î4)

T1 față de `T0-T3`, brațul rece, `θ = 10`. Coloana a treia numără ratările față de
oracol:

| `α` | Închise `nedetectat` | Ratări | Octeți economisiți |
|---|---|---|---|
| **1** | **0** | **0** | **0,19%** |
| 0,75 | 121 | 1 | 32,21% |
| 0,5 | 731 | 24 | 91,67% |
| 0,25 | 861 | 30 | peste 99,9% |
| 0 | 865 | 34 | peste 99,9% |

La orice `α`, T1 închide aceleași 54 de conținuturi `malițios`. Doar `α = 1` are
zero ratări, deci doar el e în regiunea utilizabilă (`METRICS.md` §4.3). Restul
arată prețul: prima treime din octeți costă o ratare, iar următoarele două încă
23. Cu 88 de conținuturi `malițios`, nu se poate susține nicio rată.

În brațul semiînzestrat, la aceleași `α`, se închid 0, 111, 544, 589 și 589 de
conținuturi, fără nicio ratare. Dar acolo oracolul nu dă `malițios` niciun
conținut, deci nu era ce rata.

### Plafonul, pragul și brațul (Î3, Î5)

- **T2 nu are putere în niciunul din cele 60 de rânduri** ale lui: la ambele
  plafoane, pe ambele brațe, la toate pragurile și la toți `α`. La 16 KiB, la
  punctul declarat, închide același conținut și pierde 7,56 MiB.
- **T1 are putere la toate pragurile și la toți `α` în brațul rece.** În cel
  semiînzestrat nu are la `α = 1`, la `θ = 10` și la `θ = 15`, fiindcă nu închide
  nimic.

## 6. Ce rezultă

- **Scara implicită devine `T0-T1-T3`.** T2 iese, după regula fixată înainte
  (`PROTOCOL.md` §2.4). Contractul se actualizează separat.
- **Nu înseamnă că T2 e o idee greșită în general.** Cu acest oracol, aceste
  regiuni și acest corpus, regiunile costă mai mult decât aduc. Alte regiuni sau
  reguli cer o pre-înregistrare nouă.
- **La `α = 1`, divulgarea progresivă nu economisește aproape nimic dintr-un fișier
  nedetectat.** Câștigul la punctul strict vine doar din conținuturile închise
  `malițios` devreme. E o limită a garanției, nu a implementării, și trebuie spusă
  lângă orice cifră despre octeți.
- **Limitele din secțiunea 8 a pre-înregistrării** rămân toate. Cea mai importantă
  aici: economia depinde de câteva fișiere mari.
