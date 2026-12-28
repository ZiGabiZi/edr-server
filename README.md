# edr-server

Backend-ul care primește ce trimit agenții, decide **cui are voie să creadă** și
măsoară **cât a costat** observarea.

Un EDR obișnuit are de ales între două extreme: urcă fișierele pe server, cu
tot ce conțin, sau primește doar amprente și nu vede nimic din ce nu cunoaște
deja. Proiectul acesta propune o cale la mijloc, **divulgarea progresivă**:
endpoint-ul trimite întâi amprenta, iar serverul cere mai mult despre un fișier
doar când nu poate decide și doar cât îi trebuie ca să ajungă la verdictul pe
care l-ar da analizând fișierul întreg. Serverul e partea care știe, decide și
numără.

Construit în FastAPI. Perechea lui:
[edr-agent](https://github.com/ZiGabiZi/edr-agent), care rulează pe endpoint și
decide ce merită trimis. Regulile comune sunt în [contracts/](contracts/),
identice în ambele repo-uri și verificate automat.

Lucrare de licență.

---

## Treptele divulgării

| Treaptă | Ce primește serverul | Ce poate decide | Stadiu |
|---|---|---|---|
| T0 | amprenta SHA-256 și metadatele, niciun octet de conținut | reputația amprentei, memoria parcului, un verdict deja obținut | implementată și măsurată pe parc |
| T1 | o descriere structurală de cel mult 128 B, fără niciun șir din fișier | indicatorii structurali | implementată și probată cap la cap, local și pe laborator; nemăsurată încă pe parc |
| T2 | regiuni ale fișierului, cerute după nume | indicatorii pe regiunile primite | scoasă din scara implicită: la [testul offline](measurements/putere-1-rezultate.md) a costat mai mult decât a economisit |
| T3 | fișierul întreg, cu amprenta recalculată de server | verdictul complet | proiectată; e scrisă doar judecata fișierului întreg, aceeași ca a oracolului |

Regulile complete (motorul și oracolul, decizia pe treaptă, mașina de stări pe
amprentă, canalul de escaladare) sunt în
[contracts/PROTOCOL.md](contracts/PROTOCOL.md). Felul în care se măsoară costul
e în [contracts/METRICS.md](contracts/METRICS.md).

---

## Ce face serverul

- **Primește evenimente și heartbeat-uri autentificate**, cu o cheie proprie
  pentru fiecare agent, legată de identitatea din corpul cererii.
- **Ingestie idempotentă**: retransmisiile aceluiași eveniment nu creează
  duplicate, deci livrarea *at-least-once* a agentului e sigură.
- **Urmărește continuitatea fiecărui agent** pe trei axe separate (repornire,
  ferestre ratate, încercări eșuate) și **starea supravegherii**, nu doar
  prezența.
- **Consultă reputația la T0**: un instantaneu de 72.029.536 de amprente din
  RDS (NIST) și MalwareBazaar, pe două axe, cu răspunsul dat ca dispoziție de
  treaptă, niciodată ca verdict.
- **Ține memoria parcului**: pe câte mașini a văzut fiecare conținut.
- **Decide la T0, în banda minimă,** dacă un fișier se închide aici sau urcă pe
  scară, și consemnează decizia.
- **Cere vectorul T1** al fișierelor care urcă, îl judecă și ține minte verdictul.
  Cere aceeași dovadă și altei mașini, ca un singur agent să nu poată decide pentru
  tot parcul.
- **Măsoară pe fir cât a plecat de pe fiecare endpoint** și publică raportul
  față de un sistem care ar urca tot, pe rulări de măsurătoare cu nume.
- **Păstrează pre-înregistrările** măsurătorilor în [measurements/](measurements/):
  predicțiile se comit înainte de rulare.
- **Are extractorul T1, [`pdp/`](pdp/)**, același pachet ca pe agent, fișier cu
  fișier. Serverul citește cu el vectorul primit; la T3 va reface singur vectorul
  din fișierul întreg. Ce descrie și de ce iese identic pe două sisteme e explicat în
  [README-ul agentului](https://github.com/ZiGabiZi/edr-agent#pdp-un-fișier-descris-în-cel-mult-128-de-octeți),
  unde e scris pachetul.

---

## Ce s-a demonstrat

| Rezultat | Cum |
|---|---|
| **Pe un parc de cinci endpoint-uri, fiecare cifră prezisă dinainte a ieșit exact:** banda pe fiecare endpoint, politica strictă, brațul rece, prevalența, dispoziția și concentrarea. Un corpus de 1494 de conținuturi, eliberat pe rând pe cinci mașini Windows clonate: 5784 de evenimente, fără nicio dublură. | măsurătoare cu predicțiile pre-înregistrate înainte de rulare |
| **Memoria parcului reduce escaladările de zeci de ori.** Primul endpoint ar fi escaladat 535 de conținuturi; fiecare dintre următoarele, doar 10–16. În total 589 de escaladări, câte una pe fiecare conținut necunoscut. Fără sursa de amenințări (brațul rece) ar fi fost 919. | aceeași măsurătoare |
| **Costul T0 nu crește odată cu parcul.** Octeții pe fir ai fiecărui endpoint diferă de ai primului cu cel mult 0,38%. | aceeași măsurătoare |
| **5,04 MB trimiși față de 138,2 GB dacă s-ar fi urcat fișierele** (raport 0,000036). Raportul depinde de mărimea fișierelor din corpus și nu e, singur, afirmația lucrării. | aceeași măsurătoare |
| **De ~567 de ori mai puțini octeți decât urcarea fișierelor** pe un corpus sintetic de 444 de fișiere (143,1 MiB). | linia de bază, cu definiția metricii de atunci[^baza] |
| **Histograma prevalenței a reprodus exact predicția** `{1: 363, 2: 64, 3: 21, 5: 1046}`, întâi pe amprente sintetice, apoi pe parc. | condusă cu planul de plasare al corpusului |
| **Descrierea T1 iese identică pe agent și pe server.** Vectorii de referință ai fixture-urilor din edr-agent se reproduc aici octet cu octet. | testele lui `pdp/` pe Python 3.12 (al serverului), pe Windows și pe Linux |
| **Oracolul dă același verdict de fiecare dată și nicio alarmă falsă pe cele 1164 de conținuturi benigne.** Două rulări complete pe corpus au ieșit identice octet cu octet. Prinde 88 din cele 330 de malițioase, prea puține ca să se poată susține o rată a ratărilor; din cele 575 de conținuturi aflate în RDS nu marchează niciunul. | [rezultatele](measurements/oracol-1-rezultate.md), cu predicțiile pre-înregistrate înainte de rulare |
| **T1 merită să stea pe scară, T2 nu.** T1 închide 54 din 919 conținuturi și economisește 54,56 MiB, adică doar 0,19%; T2 închide unul singur și costă mai mult decât aduce. | [testul de putere](measurements/putere-1-rezultate.md), offline |
| **YARA pe agent ar scădea octeții de la 27,85 GiB la cel mult 37,90 MiB,** dar serverul n-ar mai verifica un `nedetectat`, iar scara ar deveni trivială. E un termen de comparație, nu protocolul. | [comparația](measurements/yara-agent-1-rezultate.md), offline |
| **Contractele și `pdp/` nu pot diverge între agent și server** fără ca testele unuia dintre repo-uri să pice. | testele de sincronizare din ambele repo-uri |

[^baza]: Atunci numărătorul era estimat din evenimentele stocate, iar numitorul
    nu includea plicul. Cifra n-a fost recalculată cu definiția de azi, iar
    corpusul ei, cu fișiere umplute cu un singur octet repetat, nu spune nimic
    despre parc.

---

## API

| Rută | Metodă | Cere | Ce face |
|---|---|---|---|
| `/health` | GET | — | verificare de disponibilitate |
| `/api/agents/register` | POST | secret de înrolare **sau** cheie de agent | înrolează sau re-înregistrează, emite cheia |
| `/api/agents/{id}/heartbeat` | POST | cheia lui `{id}` | starea agentului, verdict de continuitate, directive, cererile de dovezi |
| `/api/events` | POST | cheia agentului din corp | ingestie idempotentă de evenimente |
| `/api/disclosures` | POST | cheia agentului din corp | primește răspunsul la o cerere de dovezi |
| `/api/runs/{eticheta}` | POST | secret de operator | deschide o rulare de măsurătoare cu nume |
| `/api/agents/monitoring` | GET | secret de operator | ce endpoint-uri sunt supravegheate și tranzițiile lor |
| `/api/agents` | GET | **nimic** | inventarul parcului |
| `/api/events` | GET | **nimic** | fluxul de evenimente al unei rulări |
| `/api/metrics/disclosure` | GET | **nimic** | raportul divulgare / always-upload, cu toate cifrele de mai jos |
| `/api/runs`, `/api/runs/current` | GET | **nimic** | catalogul rulărilor și rularea curentă |

Rutele de citire primesc `run_id=<eticheta>` sau `all_runs=true`; implicit
descriu rularea curentă. Metrica primește și `agent_id`.

Secretul de operator se trimite în antetul `X-Operator-Secret` și e separat de
cel de înrolare (edr-server#12): niciunul nu deschide ce deschide celălalt, iar
secretul de înrolare se poate roti fără să se închidă accesul la rulări. Un
secret de operator identic cu cel de înrolare închide rutele de operator. Cele
cinci rute de citire sunt deliberat deschise,
fiindcă analistul nu are încă un secret propriu. E o gaură cunoscută, urmărită
ca issue (edr-server#9), nu o scăpare; ce garantează totuși proiectarea e că
prin ele **nu se scurg credențiale** și nici lista mașinilor oarbe.

Contractul complet al antetelor: [contracts/AUTH.md](contracts/AUTH.md).
Contractul corpurilor: [contracts/wire-contract.json](contracts/wire-contract.json).

---

## Serverul e frontiera de încredere

Agentul rulează pe o mașină care poate fi compromisă, iar „build vechi" și
„build modificat" produc intrări identice. Nicio invariantă importantă nu se
sprijină deci pe corectitudinea agentului.

### Autentificare legată de conținut

Fiecare scriere verifică două lucruri separate: că **cheia e cunoscută** și că
ea aparține chiar `agent_id`-ului din corpul cererii. Al doilea pas e cel mai
ușor de uitat, iar fără el primul nu valorează mare lucru: toți agenții ar fi
autentificați și oricare ar putea scrie în numele oricui, deci un endpoint
compromis ar putea fabrica activitate pe altă mașină.

### Ordinea verificărilor e o decizie de securitate

Pe `/api/events` și `/api/disclosures`: identitate → legare cu corpul → abia apoi
existența agentului.

Invers, diferența dintre `404` și `200` ar spune unui agent autentificat care
`agent_id`-uri există în parc: o rută de enumerare oferită tocmai celui care nu
are voie să știe.

### Codurile de răspuns sunt alese pentru ce face agentul cu ele

`401` identitate nerecunoscută, `403` identitate acceptată dar acțiune refuzată,
`409` nume revendicat de altă mașină, `422` payload invalid. Distincția nu e
cosmetică: agentul ia decizii ireversibile pe baza lor. Un `422` întors greșit îl
face să-și șteargă un eveniment din coadă; un `409` clasificat ca fatal îl făcea
să se oprească tăcut la pornire.

Pe `/api/disclosures`, `409` înseamnă doar că răspunsul e deja primit, iar `410` că
cererea nu mai e deschisă. O cerere a altui agent primește tot `410`, ca una expirată:
un cod diferit ar spune ce cereri au ceilalți.

Mesajul de `401` nu spune dacă antetul lipsea, era greșit sau fusese revocat. Un
client legitim n-are ce face cu diferența; unul care ghicește chei ar afla din ea
exact ce caută.

### Cheile nu stau lângă agenți

Depozitul păstrează **SHA-256** al cheii, niciodată cheia. Verificarea nu are
nevoie de valoarea originală: se calculează amprenta celei prezentate și se
caută în dicționar, deci căutarea însăși e comparația.

Depozitul e ținut **separat** de registrul de agenți, din două motive
independente. Unul de confidențialitate: `GET /api/agents` e public, iar o cheie
scrisă în dicționarul agentului ar fi ajuns direct în răspunsul ei. Altul de
disponibilitate: registrul e volatil și se pierde la repornire, dar cheile sunt
persistate. Dacă ar dispărea odată cu el, tot parcul ar rămâne blocat afară,
fiindcă agenții și-au consumat deja secretul de înrolare.

---

## Ce știe serverul despre un agent

### Trei axe de continuitate, deliberat neamestecate

| Semnal | De unde vine | Ce răspunde |
|---|---|---|
| **repornire** | `agent_instance_id`, incarnarea procesului | procesul agentului a repornit? |
| **ferestre ratate** | ceasul propriu al serverului (`last_seen`) | cât timp a fost endpoint-ul neacoperit? |
| **încercări eșuate** | contorul de secvență al agentului | câte heartbeat-uri n-au ajuns? |

Motivul separării: un singur contor purta înainte două semnale ortogonale, „a
repornit procesul" și „a sosit un pachet mai vechi", iar ele arată identic dacă
privești un singur număr.

Iar durata **nu poate** fi derivată din secvență: încercările agentului sunt
rărite de backoff exponențial, deci golul de secvență descrie retry-urile, nu
timpul. La 10 secunde interval, o pană de 10 minute produce ~7 încercări față de
~86 de ferestre reale. Serverul are a doua mărime din surse proprii, fără să
ceară niciun câmp nou și fără să creadă ceasul endpoint-ului.

### Ingestie idempotentă

Retransmisiile aceluiași `client_event_id` nu creează duplicate, ceea ce face
livrarea *at-least-once* a agentului sigură de folosit. Vederea din registrul de
prevalență, evenimentul și decizia benzii se scriu într-o singură tranzacție,
deci o inserare picată nu lasă nimic în urmă.

Un `client_event_id` cunoscut, dar cu alt `sha256`, nu e o retransmisie: se
păstrează primul eveniment, iar sosirea apare în jurnal și în
`ingestion.client_event_id_conflicts`, din `GET /api/metrics/disclosure`.

### Supravegherea, nu doar prezența

Un agent poate fi `online` și orb în același timp: heartbeat-ul merge, dar
spool-ul nu s-a deschis, un director lipsește sau un fir a murit. De aceea
fiecare heartbeat poartă câmpul `monitoring` (`active`, `partial`,
`spool_unavailable`, `monitor_unavailable`, `stopped`), iar la fiecare schimbare
serverul creează evenimentul `agent_monitoring_changed`, persistat cu eticheta
rulării. Starea nu apare pe rutele publice, fiindcă lista mașinilor oarbe e o
hartă de țintire; se citește prin `GET /api/agents/monitoring`, cu secretul de
operator. Câmpul e declarat de agent despre el însuși, deci prinde defecte, nu
sabotaj.

---

## Măsurătoarea pe care o deține serverul

Agentul trimite amprente, nu conținut. Serverul e locul unde se poate spune
**cât a costat asta**, pentru că el are toate datele.

```
GET /api/metrics/disclosure
```

| Secțiune | Ce spune | Definiția |
|---|---|---|
| `run` | ce rulare descrie cifra și cine a numit-o | `METRICS.md` §9 |
| `always_upload`, `progressive`, `ratio` | numitorul, numărătorul și raportul lor | §1, §2 |
| `unmeasured` | ce n-a putut fi măsurat, pe cauze | §2.1, §2.2 |
| `calibration` | cât greșește estimatorul față de fir | §7.6 |
| `by_tier` | ce s-a divulgat pe fiecare treaptă | §3.4 |
| `measured`, `reconciliation` | octeții numărați pe fir și dacă agentul și serverul se încadrează unul pe altul | §7 |
| `reputation` | dispozițiile de la T0 | §3.5 |
| `prevalence` | pe câte mașini a văzut parcul fiecare conținut | §3.6 |
| `band` | ce decide banda minimă la T0 și câte sosiri a închis un verdict | §3.7 |
| `requests` | cum s-au încheiat cererile de dovezi, câți octeți a trimis fiecare endpoint, cât au costat cererile și ce a arătat a doua dovadă | `PROTOCOL.md` §6.8 |
| `ingestion` | câte sosiri au refolosit un `client_event_id` cu alt hash | §1.3 |

**Numărătorul e măsurat, nu estimat.** Agentul declară în antete câți octeți a
pus pe fir, serverul numără ce a primit, iar raportul folosește octeții numărați
de server (`numerator_source: measured`). Intră aici evenimentele și răspunsurile
la cererile de dovezi, cu sau fără vector; ale doua se văd și separat, la
`progressive.evidence_bytes`. Când măsurătoarea lipsește sau descrie alt
experiment, cifra revine la estimare și spune asta. **Numitorul** e
`conținut + plic`: `file_size` e obligatoriu prin contract la orice eveniment cu
amprentă validă, iar plicul e corpul cererii care a adus evenimentul, măsurat
cu aceeași riglă ca numărătorul (edr-server#14). `always_upload.concentration`
spune cât din numitor vine de la fișierul cel mai mare și de la fiecare agent.

Metrica ține separat **conținutul divulgat** de **costul metadatelor**. Zero
conținut nu înseamnă cost zero: canalul de evenimente circulă la fiecare fișier
atins, nu doar la cele escaladate, iar o metrică ce ar raporta doar conținutul ar
fi adevărată și înșelătoare în același timp.

Raportează explicit și ce **nu poate** număra: fișierele fără amprentă reușită
n-au dimensiune, deci numitorul e o subestimare. Statusurile rămân separate,
pentru că `unstable` e cost impus de fișier, iar `skipped_capacity` și
`skipped_shutdown` sunt cost impus de agent.

**Pre-înregistrarea.** Predicțiile unei rulări se scriu și se comit în
[measurements/](measurements/) înainte ca eticheta ei să fie deschisă. Data
commit-ului public e dovada că predicțiile au venit înaintea rezultatelor.

---

## Instantaneul de reputație

Ce știe serverul despre un fișier înainte de orice analiză decide cât se poate
închide la treapta zero, deci decide afirmația principală: un fișier escaladează o
dată, pe o mașină, iar restul parcului îl recunoaște gratis. Fără memoria asta,
costul per endpoint ar fi constant în dimensiunea parcului.

**Se construiește afară, se citește înăuntru.** Importul cere ~169 GiB de spațiu
tranzitoriu; serverul are 66 liberi. Dar motivul nu e aritmetic: într-un mediu
izolat, o bază de reputație nu se construiește în rețeaua închisă, ci afară, și
se livrează ca artefact. Construirea și verificarea (`reputation_import_rds.py`,
`reputation_import_bazaar.py`, `reputation_build.py`, `reputation_coverage.py`)
rulează pe gazdă și n-ar putea rula aici. Pe server rulează doar citirea
(`reputation_store.py`), dispoziția la ingestie (`reputation_disposition.py`) și
cifra publicată (`reputation_metrics.py`); `reputation_probe.py` merge oriunde
se află instantaneul.

### Construirea, pe gazdă

```bash
curl -L -C - -o RDS_2026.03.1_modern_minimal.zip https://s3.amazonaws.com/rds.nsrl.nist.gov/RDS/rds_2026.03.1/RDS_2026.03.1_modern_minimal.zip
sha1sum RDS_2026.03.1_modern_minimal.zip # contra sumei publicate de NIST
python3 -m zipfile -e RDS_2026.03.1_modern_minimal.zip rds_2026/
```

```bash
.venv/bin/python -m app.services.reputation_import_rds --sursa rds_2026/RDS_2026.03.1_modern_minimal.db --depozit storage/reputation.build --versiune 2026.03.1

.venv/bin/python -m app.services.reputation_import_bazaar --sursa inventar/inventar.json --depozit storage/reputation.build

.venv/bin/python -m app.services.reputation_build --iesire storage/reputation.db --sigileaza-din storage/reputation.build
```

| etapă | durată | spațiu |
|---|---|---|
| descărcare | 45 min | 18,8 GB |
| dezarhivare | 50 min | 169 GiB |
| import, 432,9 M rânduri citite | ~2 h | 3,5 GB |
| sigilare | 10 min | 3,06 GiB (3,28 GB) |

Importul RDS e reluabil: `Ctrl+C` oricând, iar reluarea continuă de la ultima
amprentă comisă și ajunge în aceeași stare ca o rulare neîntreruptă. Baza de lucru
`.build` nu e instantaneul: devine unul abia prin sigilare, care o trece prin
`VACUUM INTO`. Pasul acela nu e o optimizare: o bază lăsată în WAL nu se poate
deschide read-only fără drept de scriere, fiindcă cititorul are nevoie să creeze
`-wal` și `-shm`.

După sigilare se șterg baza NIST și `.build`. Pe server pleacă doar fișierul de
3,06 GiB.

### Verificarea, înainte de livrare

```bash
.venv/bin/python -m app.services.reputation_coverage --manifest Corpus_Manifest/manifest.json --instantaneu storage/reputation.db --amprenta <amprenta>
```

Două verificări de sănătate, enunțate înainte de prima rulare: artefactele
compilate local trebuie să **lipsească** din RDS, iar binarele de sistem trebuie
să **apară**, peste 50%. Primul eșec înseamnă că nu există categoria de fișiere
benigne și necunoscute în același timp; al doilea, că ediția importată nu acoperă
versiunea de Windows folosită.

Cu `--amprenta`, raportul refuză să ruleze pe alt instantaneu decât cel numit. O
cale greșită ar produce zerouri: cea mai flatantă cifră posibilă despre un sistem
de confidențialitate, obținută dintr-o greșeală de tastare.

### Citirea, pe server

Serverul deschide fișierul `mode=ro&immutable=1`. Orice scriere eșuează, iar
`immutable=1` e o promisiune pe care o facem noi: schimbul se face prin
înlocuire, nu prin editare pe loc.

```python
from app.services import reputation_store
reputation_store.lookup(sha256_ca_32_de_octeti)   # -> Knowledge, niciodată None
reputation_store.snapshot_identity()              # amprentă + surse, pentru METRICS.md 8
```

`lookup()` întoarce întotdeauna ambele axe, *cunoscut ca software* și *cunoscut
ca amenințare*, niciodată un boolean și niciodată `None`. Nu există și nu va
exista un câmp `clean`: `CORPUS.md` 5.4 interzice verdictul curat derivat din
apartenența la RDS, iar un câmp cu numele acela ar fi citit ca verdict de prima
persoană grăbită.

**Ce se declară lângă orice cifră** (`METRICS.md` 8.1): amprenta instantaneului,
sursele consultate cu versiunile lor și **brațul ablației**. Ultimul nu e
opțional: selecția corpusului a fost făcută din inventarul de amenințări, deci un
instantaneu care îl conține închide tot stratul malițios la treapta zero. O cifră
raportată fără să spună care braț a fost rulat poate fi produsă și de o simplă
listă de amprente.

### Consultarea, la ingestie

La fiecare eveniment care poartă `sha256`, serverul consultă depozitul, persistă
rezultatul lângă eveniment și îl declară în răspuns, în **aceeași** cerere.
Nimic nu urcă în plus: dispoziția merge pe legătura descendentă, iar închiderea
la treapta zero costă exact evenimentul T0 care a fost oricum trimis.

```json
"reputation": { "disposition": "known_malicious", "source": "MalwareBazaar" }
```

Cinci valori, care enumeră cele patru celule ale 2×2-ului plus indisponibilitatea:

| valoare | ce spune |
|---|---|
| `known_malicious` | dovadă externă de amenințare; poartă proveniența |
| `known_software` | prezent în RDS; **nu** înseamnă curat |
| `both_axes` | ambele axe; celula de suprapunere, care nu se colapsează |
| `unknown` | depozitul a fost întrebat și nu știe: candidatul la treapta următoare |
| `reputation_unavailable` | depozitul **nu a putut fi întrebat** |

**Ce întoarce serverul e o dispoziție de treaptă, nu un verdict.** Spune ce se
știe la adâncimea T0, atât. Verdictele vin din motor și stau separat, în memoria
verdictelor (`PROTOCOL.md` §5.2);
`verdict`, `clean`, `benign` și `safe` sunt **câmpuri interzise** în contractul
de fir, tocmai ca enumul refuzat în depozit să nu se întoarcă pe legătură.

**Ultimele două valori nu se contopesc**, și e cea mai importantă alegere de
aici. `unknown` înseamnă „am întrebat și nu se știe". `reputation_unavailable`
înseamnă „n-am putut întreba". Adunate, o pană a instantaneului ar arăta identic
cu un corpus complet nou, adică exact variabila de care depinde afirmația
lucrării. Evenimentul se acceptă și atunci: un 5xx ar cupla disponibilitatea
telemetriei de cea a reputației, iar coada agentului ar reîncerca la nesfârșit un
eveniment perfect valid.

Dispoziția nu e o directivă. O directivă (`next_action`) spune ce trebuie făcut, o
dispoziție spune ce se știe; două mecanisme de decizie în același răspuns s-ar
contrazice pe tăcute, iar decizia aparține benzii de incertitudine.

**Ce se persistă:** dispoziția, în evenimentul stocat, deci ce știa serverul la
T0 într-o rulare se poate reconstrui după ce răspunsul a plecat. La o
retransmisie se păstrează dispoziția PRIMEI sosiri, nu a instantaneului de acum;
altfel același eveniment ar avea două adevăruri după un schimb de instantaneu.
Identitatea instantaneului se consemnează o dată **pe rulare**, în tabelul
`run_reputation`, nu pe fiecare eveniment: amprentarea citește tot fișierul, iar
o rulare vede oricum exact un instantaneu.

Cifra publicată e la `GET /api/metrics/disclosure`, în secțiunea `reputation`,
cu numitorul ei propriu (`events_with_hash`) și cu instantaneul declarat. E o
cifră **separată** de tabelul pe trepte: acela numără ce a declarat agentul că a
divulgat, aceasta numără ce a conchis serverul. Vezi `METRICS.md` 3.5, inclusiv
motivul pentru care acolo nu se publică o rată de închidere: decizia de
închidere e a benzii minime, mai jos.

### Interogarea, de mână

Ce ar răspunde serverul pentru o amprentă anume, fără server pornit:

```bash
.venv/bin/python -m app.services.reputation_probe --exemple
.venv/bin/python -m app.services.reputation_probe --sha256 <64-hex>
```

`--exemple` alege singur câte un hash din fiecare celulă ocupată a
instantaneului. Unealta trece prin exact codul folosit de ingestie și declară
amprenta, sursele și brațul ablației, dar **nu scrie nimic**: nu consemnează
nicio rulare, deci nu atinge un experiment în curs.

---

## Prevalența în parc

Instantaneul e cunoaștere împrumutată. Prevalența e prima cunoaștere care e a
parcului: la fiecare eveniment cu amprentă, serverul notează perechea
(conținut, mașină) și răspunde, în același răspuns:

```json
"prevalence": { "agents": 3, "park_agents": 5, "first_seen": "…" }
```

- **Numără mașini, nu evenimente.** O mașină care rescrie un fișier de 500 de ori
  nu e un parc. `agents` include mașina care tocmai a raportat, deci primul
  endpoint primește `1`, niciodată `0`; `park_agents` e numitorul.
- **E globală peste rulări** și nu se amprentează, fiindcă se schimbă chiar în
  timpul rulării. Se declară în schimb starea de plecare a fiecărei rulări
  (tabelul `run_prevalence`).
- **Valoarea stocată e cea de la prima sosire**, ca la dispoziție; prevalența
  curentă e o interogare separată.
- **E interzisă pe cerere.** Un endpoint care și-ar declara singur prevalența
  și-ar putea fabrica propria închidere.

Cifra publicată e histograma, în secțiunea `prevalence` (`METRICS.md` 3.6). A
ieșit exact cum fusese pre-înregistrată, `{1: 363, 2: 64, 3: 21, 5: 1046}`,
întâi pe amprente sintetice conduse cu planul de plasare al corpusului, apoi pe
parc.

---

## Banda minimă de incertitudine, la T0

Dispoziția și prevalența sunt dovezi. Banda e locul unde dovezile devin o
decizie: pentru fiecare eveniment cu amprentă, serverul decide dacă fișierul s-ar
închide la T0 sau ar urca pe scară. Decizia stă în depozitul serverului (tabelul
`event_band`), nu în răspuns: agentul află prin `next_action` doar că îl așteaptă
o cerere, nu și de ce.

Un tabel de decizie, nu un scor (`app/services/uncertainty_band.py`, politica
`t0-min-1`). Primul rând care se potrivește câștigă:

| dispoziție | văzut înainte în parc | decizie |
|---|---|---|
| `known_malicious`, `both_axes` | oricum | `close_threat` |
| `reputation_unavailable` | oricum | `hold` |
| `unknown` | nu | `escalate` |
| `unknown` | da | `inherit` |
| `known_software` | oricum | `close_known` |

**Prevalența nu închide benign nimic.** Regula „răspândit pe multe mașini, deci
bun" ar transforma malware-ul de pe trei mașini din cinci în ratări construite
prin proiectare. Aici prevalența înseamnă doar că parcul a plătit deja
escaladarea conținutului (`inherit`): un fișier necunoscut escaladează o dată, pe
prima mașină, iar celelalte moștenesc verdictul. Rândul de amenințare e primul,
deci un fișier malițios cunoscut se închide ca amenințare oricât de răspândit
ar fi.

**Un `hold` nu așteaptă o a doua vedere.** Când depozitul de reputație răspunde din
nou, serverul întreabă de fiecare conținut rămas în `hold`, iar cele necunoscute
pleacă la analiză (`PROTOCOL.md` §5.8). Decizia evenimentului rămâne `hold`; ce s-a
aflat după apare în `band.held_contents`.

Cifra publicată e **tabelul**, în secțiunea `band` (`METRICS.md` 3.7): celulele
dispoziție × văzut înainte × prevalență la sosire, din care se citește orice
politică fără altă rulare. Alături stau ambele politici pre-înregistrate
(`t0-min-1` și varianta strictă, care tratează `known_software` ca `unknown`),
plus golurile. Pe parc, banda a dat exact predicția scrisă înainte: 589 de
escaladări, câte una pe conținut necunoscut, iar în brațul rece 919.

---

## Cererea T1, de la `escalate` la verdict

Când banda trimite un fișier la analiză, serverul îi cere vectorul T1 agentului care
l-a raportat. Cererea pleacă în răspunsul la heartbeat, iar dovada vine la
`POST /api/disclosures`. Regulile întregi sunt în `PROTOCOL.md` §5 și §6.

| Întrebarea | Regula |
|---|---|
| pe cine întreabă | agentul pornit care a raportat fișierul cel mai recent; dacă nu poate răspunde, pe următorul |
| câte cereri deodată | cel mult 8 trimise unui agent și fără răspuns; restul așteaptă pe server |
| cât așteaptă răspunsul | 5 minute de la prima trimitere; dacă agentul tace 90 de secunde, trece mai departe |
| dacă toți sunt opriți | cererea așteaptă, cel mult 7 zile de la raportare |
| ce iese | `malițios`, când dovada trece pragul; altfel fișierul rămâne nedecis, pentru T3 |

**Agentul nu așteaptă heartbeat-ul obișnuit.** Răspunsul la eveniment poartă
`next_action: request_pending`, iar agentul trimite atunci unul imediat.

**O repornire nu pierde cererile.** Ele, dovezile și verdictele stau în baza de
evenimente. După o repornire, o cerere fără răspuns se trimite din nou, cu termenul
întreg.

**Un fișier redenumit nu e cerut din nou, dacă se poate.** La PE, msi, lnk și arhive,
extensia schimbă un singur steag din vector, deci serverul judecă fișierul din dovada
pe care o are (`PROTOCOL.md` §3.7). La scripturi și html o cere din nou.

**Un verdict are nevoie de doi agenți.** Vectorul e o afirmație a agentului, deci
serverul cere aceeași dovadă și altei mașini care are fișierul (`PROTOCOL.md` §5.2).
Dacă același extractor dă dovezi diferite, verdictul nu se mai folosește, iar fișierul
rămâne nedecis. Dacă extractoarele au versiuni diferite, dovezile nu se pot compara,
deci e întrebat încă un agent.

**Un verdict închide la T0 sosirile următoare ale fișierului** (`close_verdict`): până
la confirmare, doar pe mașina care a dat dovada, apoi pe toate. Se scrie separat de
decizia benzii, care nu se schimbă, și se numără în `band.closed_by_verdict`.

---

## Rulare și operare

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt
```

```bash
EDR_ENROLLMENT_SECRET=alege-un-secret EDR_OPERATOR_SECRET=alege-altul .venv/bin/python -m uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Fără variabilele de mediu, serverul generează singur fiecare secret la prima
folosire și îl scrie în `enrollment_secret.txt`, respectiv `operator_secret.txt`,
logând **calea**, niciodată valoarea. Secretul de operator generat așa costă o
cerere refuzată: prima cerere pe o rută de operator îl creează și primește 401. Nu există mod
„fără secret": un server care ar accepta înrolări neautentificate când
configurarea lipsește ar transforma o omisiune de operator într-o gaură tăcută.

Revocarea unei chei se face direct pe server:

```python
from app.services import auth_service
auth_service.revoke_agent_key("endpoint-01")
auth_service.list_key_records()   # amprente, niciodată chei
```

Are efect după repornirea serverului, fiindcă procesul ține cheile în memorie.
E o limitare cunoscută, urmărită ca issue (edr-server#10).

### Rularea de măsurătoare

Fiecare eveniment poartă eticheta rulării în care a sosit. La pornire serverul
deschide singur o rulare `auto-...`; un experiment se face sub o etichetă dată de
operator, deschisă înainte ca agenții să trimită ce trebuie măsurat:

```bash
curl -s http://<server>:8000/api/runs/current
curl -s -X POST -H "X-Operator-Secret: <secret>" http://<server>:8000/api/runs/<eticheta>
```

Eticheta are cel mult 64 de caractere (litere, cifre, `.`, `_`, `-`, cu început
alfanumeric), nu poate începe cu `auto-` și nu poate fi `current`. **O etichetă
folosită o dată nu se mai poate redeschide** (409), iar o repornire a serverului
deschide o rulare `auto-` nouă, deci un experiment întrerupt continuă sub alt
nume. Numărătorul măsurat descrie procesul curent, așa că metrica se citește
înainte să deschizi altă rulare în același proces (`METRICS.md` §7.5, §9).

### Testele

1916 teste, dintre care unul se sare, după sistemul de operare:

```bash
.venv/bin/python -m pytest app/tests -q
```

Verificările cross-repo cer clona `edr-agent` alături. Absența ei e skip local și
eșec sub CI; `EDR_REQUIRE_PEER_REPO` forțează oricare comportament. Tot din
clona agentului vin fixture-urile pe care `app/tests/test_pdp.py` reface
vectorii de referință.

Dependențele lui `pdp/` (`pefile`, `olefile`, `signify` cu `mscerts`) sunt
fixate la aceleași versiuni ca pe agent. `oscrypto` se instalează dintr-o
arhivă a unui commit de pe GitHub, verificată de pip după amprenta ei:
versiunea 1.3.0 de pe PyPI nu recunoaște OpenSSL 3.0.13 de pe VM.
`yara-python` e doar aici, nu și pe agent: regulile rulează numai pe server.

### Rulesetul YARA

Regulile vin din YARA Forge și au licențe diferite, deci nu stau în repo. Se
refac din arhiva publică, descărcată de mână de la
[release-ul 20260830](https://github.com/YARAHQ/yara-forge/releases/tag/20260830)
(`yara-forge-rules-core.zip`):

```
python -m rules.ruleset --archive <calea către arhivă>
```

Scriptul verifică SHA-256-ul arhivei, păstrează regulile cu licență declarată
care citesc doar conținutul și scrie textul în `rules/build/`. Amprenta lui,
fixată în [rules/ruleset.py](rules/ruleset.py), intră în cheia oricărui verdict.
Testele nu au nevoie de arhivă: își scriu singure reguli mici.

### Pe VM, ca serviciu

Pe VM-ul de laborator serverul rulează sub systemd. Pregătirea se face o
singură dată, după un snapshot: actualizări, SSH doar cu cheie, firewall
deschis doar rețelei de laborator, serviciul și dreptul de a-l reporni fără
parolă. Efectul rămâne în `/etc`, nu în repo.

```bash
sudo bash deploy/setup-vm.sh --allow-service-control
sudo systemctl restart edr-server     # după o modificare de cod
journalctl -u edr-server -f           # ieșirea live
```

Portul se deschide abia după amprenta lui `reputation.db`: ~10 s cu fișierul
în cache, până la câteva minute după un boot la rece. Agentul reîncearcă
singur, deci nu trebuie oprit. Oprirea se face cu `systemctl stop` sau „Shut
Down Guest”, nu cu Power Off, ca jurnalul WAL să ajungă în `edr_server.db`.

Înaintea unei rulări pe parc, `deploy/preflight_identity.py` verifică în
registrul serverului că endpoint-urile clonate au identități distincte.

---

## Cum a fost construit și verificat

**Contractul de fir e un artefact partajat, verificat automat.** `edr-agent` nu
poate importa modulele de aici, fiind repo-uri separate, deci își ținea propria
copie a numelor de câmpuri, actualizată din memoria unui om. Un câmp redenumit pe
o singură parte nu producea nicio eroare: producea **date lipsă**, descoperite
luni mai târziu.

`contracts/wire-contract.json` e comis identic în ambele repo-uri. Testele
confruntă schemele Pydantic cu el, *și* cele două exemplare între ele. La fel
pentru documentele de reguli (`AUTH.md`, `METRICS.md`, `CORPUS.md`,
`PROTOCOL.md`): la `AUTH.md`, de exemplu, o divergență ar produce un `401`
permanent care arată exact ca o cheie greșită.

**Un câmp necunoscut se aude, dar nu respinge.** Pydantic aruncă implicit cheile
nedeclarate: agentul primea `200 OK`, iar câmpul rămânea `None`. `WireModel`
loghează acum cheia, cu numele ei.

Deliberat *nu* `extra="forbid"`, deși ar face greșeala imposibil de ratat: un
`422` ar face agentul să trateze evenimentul ca poison message și să-l șteargă.
Adică exact greșeala pe care „forbid" o face vizibilă ar opri monitorizarea. Un
câmp necompletat e recuperabil; un eveniment șters, nu.

**Testele apără invariante, nu linii.** Un test verifică faptul că înregistrarea
nu adoptă incarnarea; altul, că modelul de eveniment nu poate purta conținut,
prin **forma numelui de câmp**, nu printr-o listă fixă, deci acoperă și câmpuri
pe care nimeni nu le-a inventat încă.

**Măsurătorile au predicțiile scrise înainte.** Fiecare cifră așteptată e fixată
înainte de deschiderea rulării, iar rezultatul se compară cu ea, nu invers.
Brațul rece al reputației se calculează din aceeași rulare, ca afirmația să nu
depindă de faptul că sursa de amenințări conține chiar mostrele corpusului.

**Fiecare problemă devine întâi un issue**, care numește lanțul de eșec, nu
simptomul. Urma scrisă a problemelor găsite face parte din valoarea lucrării.

**Canalul T1 e probat cap la cap, local și pe laborator.** Întâi, serverul și agenții
reali au rulat pe același calculator, fiecare în procesul lui, cu fișiere inofensive:
verdict, confirmare și închiderea sosirilor următoare, un agent care trimite o dovadă
falsă, depozitul de reputație căzut și revenit, opriri în mijlocul calculului și agenți
care nu răspund, aceștia cu termene scurtate.

Apoi, cu serverul ca serviciu pe Linux și două endpoint-uri Windows, cu termenele la
durata lor: o cerere expirată și una a unui agent oprit, preluate de celălalt, rețeaua
tăiată, serviciul repornit cu o cerere deschisă și octeții dovezilor, egali în metrică
și în bază. Amândouă sunt probe funcționale, fără mostre reale. Cât costă T1 pe tot
parcul rămâne de măsurat.

**Verificare end-to-end pe laborator.** Serverul rulează ca serviciu systemd pe
un VM, iar agentul pe cinci endpoint-uri Windows clonate, fiecare cu identitate
proprie. Scenariile manuale acoperă chei greșite, identități împrumutate,
revocări și restarturi de server cu registru volatil.

---

## Contribuții proprii

Partea de server a lucrării:

1. **Metrica de divulgare ca proprietate verificabilă**, nu ca afirmație.
   Numitorul e impus prin contract și protejat de validator, tocmai pentru că nu
   se poate reconstrui retroactiv. Un EDR care spune că trimite puțin face o
   promisiune; unul care măsoară și publică raportul face o afirmație care poate
   fi infirmată.

2. **Separarea a trei semnale de continuitate** care erau confundate într-un
   singur contor, cu argumentul cantitativ pentru care durata nu poate fi
   derivată din secvență.

3. **Ferestre ratate derivate din ceasul propriu al serverului**, fără câmp nou
   pe fir și fără încredere în ceasul unui endpoint posibil compromis.

4. **Depozit de credențiale hash-uit și persistat separat de registrul volatil**,
   astfel încât calea de recuperare a parcului să supraviețuiască repornirii
   serverului.

5. **Coduri de răspuns alese după ce face agentul cu ele**, nu după convenția
   HTTP, cu ordinea verificărilor aleasă ca să nu ofere enumerare.

6. **Contracte cross-repo verificate automat**, cu politică explicită pentru
   absența repo-ului pereche: skip local, eșec sub CI. Un skip tăcut pe o mașină
   de integrare face exact cel mai puternic test din suită să tacă.

7. **Un vocabular de răspuns în care „curat" e inexprimabil**, nu interzis printr-o
   convenție. Cele cinci valori ale dispoziției enumeră complet ce poate ști
   depozitul, iar `reputation_unavailable` e separat de `unknown` tocmai pentru că
   ar fi singura defecțiune capabilă să producă exact rezultatul favorabil
   lucrării. Câmpurile care ar readuce verdictul de benignitate sunt declarate
   interzise în contract, deci o redenumire pică testele, nu revizuirea unui om.

8. **Prevalența ca memorie a parcului, nu ca dovadă de benignitate.** Banda
   minimă folosește prevalența doar ca să nu plătească de două ori escaladarea
   aceluiași conținut, niciodată ca să închidă un fișier ca bun. Decizia e un
   tabel publicat celulă cu celulă: din aceeași rulare se citește și a doua
   politică, `t0-min-1-strict`, pre-înregistrată odată cu prima, deci niciuna
   nu e aleasă după ce se văd datele.

---

## Ce urmează

**Treapta T3.** Motorul chemat de server pe fișierul întreg, pentru ce nu se decide la
T1. Până atunci, un fișier sub prag la T1 rămâne nedecis. `collect_file_path`, din
directiva de heartbeat, e un câmp nefolosit.

**T1, măsurată pe parc.** Canalul e probat doar local. Lipsește o rulare pe mașinile
virtuale, cu predicțiile scrise înainte.

Oracolul e calculat: motorul din `app/analysis/` a rulat pe fișierul întreg,
pentru fiecare conținut din corpus, după o pre-înregistrare publică
([oracol-1.md](measurements/oracol-1.md)). Verdictele și ce se poate susține cu
ele sunt în [oracol-1-rezultate.md](measurements/oracol-1-rezultate.md). Testul de
putere a arătat că T1 rămâne pe scară și T2 iese
([putere-1-rezultate.md](measurements/putere-1-rezultate.md)). Regulile YARA rămân
pe server: o comparație a măsurat ce s-ar pierde dacă ar rula pe agent
([yara-agent-1-rezultate.md](measurements/yara-agent-1-rezultate.md)).

**Noutatea la o cale.** Banda știe dacă parcul a mai văzut conținutul, nu și dacă el
apare prima dată la calea aceea.

**Direcția descendentă, măsurată doar în parte.** Contabilizarea de fir numără ce
primește serverul. Din ce trimite se numără numai cererile de dovezi; blocurile
`reputation` și `prevalence` din răspuns nu intră în nicio cifră (`METRICS.md` 1.2).

**Mediana și p95 per fișier.** Plicul fiecărui eveniment e consemnat de server,
deci distribuția din `METRICS.md` 3.2 se poate calcula, dar nu se calculează
încă.

**Verificarea semantică a canalului de evenimente.** Garanția „niciun conținut pe
canalul de evenimente" e apărată prin forma numelor de câmpuri, nu prin ce
conțin.

**Autentificarea rutelor de citire**, cu un secret propriu pentru analist,
distinct de cel de operator și de cheile agenților (edr-server#9).

**Revocare fără repornire.** O revocare rescrie fișierul, dar procesul care
rulează ține cheile în memorie și nu îl recitește (edr-server#10).

**Persistență reală, jumătatea rămasă.** Cheile, evenimentele, cererile de dovezi,
verdictele și registrul rulărilor de măsurătoare sunt persistate, deci metrica nu e
legată de pornirea curentă a procesului. `agents_store` a rămas o structură în memorie:
o repornire golește inventarul, iar continuitatea se reconstruiește din heartbeat-uri.

**TLS.** Terminarea TLS și emiterea certificatelor. Cheia de API circulă în
clar, iar autentificarea apără împotriva unui client fără secret, nu împotriva
unui ascultător pe traseu (edr-server#8).

Problemele deschise: [issues](https://github.com/ZiGabiZi/edr-server/issues).
