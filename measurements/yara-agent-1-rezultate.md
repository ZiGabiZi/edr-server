# YARA pe agent: rezultatele

Rezultatele rulării pre-înregistrate în [`yara-agent-1.md`](yara-agent-1.md) (commit
`6b20d26`, împins înainte de rulare). Testul e o comparație: protocolul nu se
schimbă prin el.

Cifrele se refac fără corpus și fără regulile YARA, din tabelele de la secțiunea 2 și
din [`oracol-1-verdicte.csv`](oracol-1-verdicte.csv).

## 1. Pe scurt

La punctul declarat (brațul rece, `θ = 10`, `α = 1`):

| Varianta | Trec de T1 | Octeți trimiși | Față de `azi` |
|---|---|---|---|
| `azi` | 865 | 29.898.572.656 (27,85 GiB) | |
| `yara-verdict` | 0 | 941.056 (0,90 MiB) | 0,003% |
| `yara-dovada-t3` | 34 | 39.745.940 (37,90 MiB) | 0,13% |
| `yara-dovada-t2` | 34 | 13.775.114 (13,14 MiB) | 0,05% |

- **YARA pe agent scoate aproape toți octeții.** Știam asta dinainte: se vedea din
  tabelele publicate.
- **Bucățile țin locul fișierului de fiecare dată când se pot cere:** 15 din 15. Aici,
  T2 are putere.
- **Scanarea costă mai puțin decât vectorul T1 de azi:** 0,21–0,23 din munca de până
  atunci a agentului.
- **Prețul e în altă parte.** Verdictul devine cuvântul agentului, unul sau două criterii
  pică (secțiunea 5), iar munca adunată a agenților crește de 2,3 ori (secțiunea 4).

## 2. Rulările și criteriile de oprire

Două rulări complete, pe 21 decembrie 2026, pe aceeași gazdă. Prima și-a scris
tabelele la 01:31, a doua la 02:32, ora României.

| Criteriul (secțiunea 9 din pre-înregistrare) | Verificat |
|---|---|
| amprentele motorului, regulilor, tabelelor și scripturilor | de scripturi, la fiecare pornire |
| celelalte condiții | codul, Python și versiunile bibliotecilor de analiză. Că gazda nu făcea altceva s-a cerut, dar nu s-a înregistrat |
| aceleași reguli și același vector ca oracolul | da, pe toate cele 919 |
| cel mult 9 scanări nereușite | 0 |
| 919 rânduri, 1494 la vederi | da |
| a doua rulare dă aceleași dovezi, vederi și bilanț | da, octet cu octet |
| totalul YARA diferă cu cel mult 20% | da, 12,3% |

| Tabelul | SHA-256, cu LF |
|---|---|
| [`yara-agent-1-dovezi.csv`](yara-agent-1-dovezi.csv) | `26313b1c154f1860a68d02975b9a2b19f52af424bb82e104169c34c32dd4f08e` |
| [`yara-agent-1-vederi.csv`](yara-agent-1-vederi.csv) | `24450f67aceebd57e3b183ffb1b289ab47066f825023289ed459c85b2ce84e33` |
| [`yara-agent-1-bilant.csv`](yara-agent-1-bilant.csv) | `0aa1daa6eb8a82a2ceaf577907a1fd7bee06be710d621c7d66766cc1093a828b` |

Timpii sunt în [`yara-agent-1-timpi.csv`](yara-agent-1-timpi.csv) și
[`yara-agent-1-timpi-2.csv`](yara-agent-1-timpi-2.csv), iar încărcarea regulilor în
[`yara-agent-1-incarcare.csv`](yara-agent-1-incarcare.csv) și
[`yara-agent-1-incarcare-2.csv`](yara-agent-1-incarcare-2.csv).

O pornire fără parola arhivelor s-a oprit înainte de prima mostră și n-a scris nimic.
Nicio abatere de la pre-înregistrare. După rulări, bilanțul a fost refăcut din tabele
cu o a doua implementare: toate cele 48 de rânduri ies la fel.

## 3. Octeții și dovada pe bucăți (Î1, Î2)

Dovada s-a cerut pentru 34 de conținuturi:

| Ce s-a întâmplat | Conținuturi |
|---|---|
| au cel mult 64 KiB, deci merg direct la T3 | 16 |
| mai mari, prinse doar de reguli care cer tot fișierul | 3 |
| **mai mari, cerute pe bucăți și dovedite** | **15** |
| cerute pe bucăți și nedovedite, sau peste plafon | 0 |

- **O dovadă e mică:** între 647 și 5.538 de octeți cu tot cu poziții, cu mediana de
  1.217. Cele 15 au împreună 26 KiB, iar fișierele lor 24,81 MiB.
- **Criteriul e îndeplinit.** Față de `yara-dovada-t3`, se economisesc 25.970.826 de
  octeți (24,77 MiB), iar fără cel mai mare fișier dovedit 12.522.028 (11,94 MiB).
- **Ce rămâne de trimis** în `yara-dovada-t2` vine aproape tot din cele 3 fișiere
  prinse doar de reguli care cer tot fișierul: 11,87 din 13,14 MiB.
- **În brațul semiînzestrat** nu se cere nicio dovadă: oracolul nu dă `malițios` niciun
  conținut necunoscut. T2 nu are deci putere acolo.

**De ce aici da și la `putere-1` nu.** Acolo serverul cerea regiuni fără să știe unde
se potrivește ceva, de la 559 de conținuturi, și a închis unul. Aici agentul știe locul
exact. T2 nu se întoarce astfel pe scara de azi: fără reguli pe agent, nimeni nu știe
ce bucăți să ceară.

## 4. Timpul și memoria (Î3)

Pe toate cele 919 conținuturi (27,90 GiB), pe un singur fir:

| | Prima rulare | A doua |
|---|---|---|
| SHA-256 | 72,0 s | 84,0 s |
| vectorul T1 | 1952,5 s | 2362,6 s |
| **YARA** | **467,3 s** | **524,7 s** |
| YARA față de primele două | 0,23 | 0,21 |
| viteza scanării | 61,1 MiB/s | 54,4 MiB/s |
| mediana unei scanări | 15,9 ms | 21,3 ms |
| cea mai lentă scanare | 34,8 s | 14,3 s |
| încărcarea regulilor | 1,2 s | 2,0 s |
| memoria ocupată de reguli | 46 MiB | 46 MiB |

Pe endpoint, scanarea durează 429–477 s pe primul, 424–472 s pe al doilea și între 11 și
18 s pe următoarele trei.

- **Un singur timp nu e de încredere.** Cea mai lentă scanare, pe un fișier de 826 MiB,
  a durat 34,8 s prima dată și 13,1 s a doua.

Explicațiile de mai jos sunt scrise după rezultat:

- **Raportul mic vine și din vectorul lent.** `pdp` calculează vectorul în Python, iar el
  ia peste 96% din munca de azi. Față de SHA-256 singur, YARA costă de 6,2–6,5 ori mai
  mult. Dacă vectorul ar fi făcut mai rapid, raportul ar crește.
- **Munca întregului parc crește de 2,3 ori.** Azi, un `nedetectat` vine din T3, deci
  ceilalți agenți nu mai fac nimic. Cu YARA pe agent, verdictul e dat la T1 și cere
  confirmarea altui agent (`PROTOCOL.md` §5.2), care reface vectorul și scanarea. Al
  doilea endpoint trece de la circa un minut la 36–43 de minute, iar tot parcul de la
  33–39 de minute la 76–91.

## 5. Cele cinci criterii (Î4)

E o proiecție offline, doar cu octeții cererilor, nu rularea care le judecă:

| Criteriul | `azi` | `yara-verdict` | `yara-dovada-t3` | `yara-dovada-t2` |
|---|---|---|---|---|
| 1. cel puțin 100 trec de T1 | 865, da | 0, **nu** | 34, **nu** | 34, **nu** |
| 2. mai puțin decât fiecare fișier la fiecare vedere | 21,63% | sub 0,001% | 0,03% | 0,01% |
| 3. fiecare endpoint următor, sub primul | da | da | da | **nu** |
| 4. nicio ratare | 0 | 0 | 0 | 0 |
| 5. cel mult 10% abțineri | 0 | 0 | 0 | 0 |

- **Criteriul 1 pică în toate variantele cu YARA pe agent.** Era scris dinainte: dacă
  T1 rezolvă aproape tot, afirmația despre scară e trivială.
- **Criteriul 3 pică în `yara-dovada-t2`,** ceea ce nu prevăzusem. Primul endpoint
  trimite 0,73 MiB, al doilea 5,15 și al treilea 7,05. Cele 3 fișiere care pleacă
  întregi apar întâi pe endpoint-urile 2 și 3. Când pleacă atât de puțin, câteva
  fișiere hotărăsc curba.
- **La criteriul 2, `azi` are și o cifră mai puțin bună:** 97,56% din ce s-ar trimite
  dacă fiecare conținut ar pleca o singură dată.
- **Criteriile 4 și 5 nu puteau pica aici,** cum spune pre-înregistrarea.

## 6. Ce rezultă

- **YARA pe agent ar economisi aproape tot ce trimite protocolul de azi.** Nu costul
  unei scanări e argumentul împotriva ei.
- **Argumentul e garanția.** Azi, un `nedetectat` la `α = 1` vine dintr-un fișier pe care
  serverul l-a primit și verificat. Cu YARA pe agent, un agent compromis poate spune
  „nimic”, iar serverul nu are cu ce să-l contrazică. Cei 27,85 GiB sunt prețul acestei
  verificări, nu o risipă a protocolului.
- **Dovada pe bucăți funcționează tehnic,** dar arată doar ce s-a potrivit. Nu apără de
  un agent care minte și nu spune nimic despre un `nedetectat`.
- **Dacă YARA trebuie să ajungă pe agent** e o hotărâre separată. Testul îi dă prețul,
  nu răspunsul.
- **Limitele din secțiunea 8 a pre-înregistrării** rămân toate: testul vine după un
  rezultat văzut, pe același corpus; dovezile sunt 15; timpii sunt ai gazdei.
