# Pre-înregistrările măsurătorilor

Un fișier pe rulare, **comis și împins înainte** de deschiderea etichetei
rulării (`METRICS.md` §9) sau, pentru oracol, înaintea rulării lui
(`PROTOCOL.md` §3.6). Data și conținutul commit-ului public sunt dovada că
predicțiile și condițiile au fost scrise înaintea rezultatelor.

De ce aici: `edr-journal` e înghețat din noiembrie 2026, iar notele private nu
au o dată pe care s-o poată verifica altcineva. Fișa completă, cu discuția și
rezultatele, poate rămâne în altă parte; aici stă partea care trebuie să fie
publică înainte de rulare.

## Numele fișierului

`<eticheta-rulării>.md`, de exemplu `masuratoare-4-oracol.md`. Eticheta e și
numele rulării pe server, deci cine o dă serverului primește exact cifrele
pre-înregistrate aici.

## Ce conține

| Secțiunea | Ce se scrie |
|---|---|
| ce se măsoară | metricile, cu trimiterea la `METRICS.md` |
| condițiile | commit-urile din `edr-agent` și `edr-server`, contractul de fir, configurația care diferă de exemplu, endpoint-urile și ordinea lor |
| corpusul | amprenta de compoziție, SHA-256 al manifestului |
| instantaneele | amprenta depozitului de reputație; pentru protocol, versiunea motorului și amprenta rulesetului |
| politica | eticheta politicii benzii, `α`, plafonul de divulgare (`PROTOCOL.md` §4–§5) |
| predicțiile | cifrele așteptate, cu felul în care au fost calculate |
| abaterile | ce diferă de plan, declarat înainte |
| oprirea | criteriile la care rularea se oprește și nu se continuă sub aceeași etichetă |

Rezultatele **nu** se adaugă în fișierul acesta după rulare. Un fișier de
rezultate separat, `<eticheta-rulării>-rezultate.md`, trimite la el, ca istoricul
din git să arate limpede ce a fost scris înainte și ce după.

## Oracolul

Pre-înregistrarea oracolului e un fișier propriu, înaintea rulării lui:
versiunea motorului cu amprenta codului, versiunea YARA, amprenta rulesetului,
amprenta tabelului de extensii, pragul `θ` și lista indicatorilor cu ponderile
și dovezile lor. Verdictul pe fiecare amprentă din manifest se calculează după
ce ea e comisă și împinsă și se publică separat, ca rezultat, înaintea primei
rulări de protocol (`PROTOCOL.md` §3.6).

Verdictele le calculează [oracol.py](oracol.py), pe gazda unde stau fișierele,
cu `requirements-dev.txt` instalat și parola arhivelor în variabila de mediu
`EDR_SAMPLES_PASSWORD`:

```
python -m measurements.oracol --preregistration <fișierul .md> --manifest <manifest.csv> --extensions <tabelul de extensii> --sources <tabelul căilor> --output <tabelul de verdicte>
```

| Tabelul | Coloanele | Public |
|---|---|---|
| extensiile | `sha256`, `extensie` (cea de pe endpoint), `clasa` (`PROTOCOL.md` §3.7) | da, amprenta lui intră în pre-înregistrare |
| căile | `sha256`, `cale`, `ambalaj` (`fisier` sau `arhiva_aes`) | nu: descrie discurile gazdei, deci stă în afara repo-ului |
| verdictele | cheia verdictului, verdictul și scorul la fiecare `θ`, indicatorii, regulile YARA, motivul unei scanări nereușite, familia, notele din antet, vectorul T1 | da, ca rezultat |

Scriptul nu pornește dacă pre-înregistrarea nu conține amprenta completă a
motorului, a rulesetului și a tabelului de extensii. Ce nu poate verifica e dacă
ea a fost comisă și împinsă înainte; asta o arată istoricul din git.

## Testul de putere

Arată dacă T1 și T2 merită să stea pe scară (`PROTOCOL.md` §2.4). Se face offline,
față de verdictele oracolului, în doi pași, ca al doilea să poată fi refăcut fără
corpus:

| Scriptul | Ce citește | Ce scrie |
|---|---|---|
| [putere.py](putere.py), cu [regiuni.py](regiuni.py) | fișierele corpusului, pe gazdă | `<eticheta>-regiuni.csv`: câți octeți s-ar trimite la T2 și ce reguli se potrivesc |
| [putere_bilant.py](putere_bilant.py) | tabelul de mai sus și verdictele oracolului | `<eticheta>-bilant.csv`: bilanțul de octeți al fiecărei trepte |

Pre-înregistrarea numește și amprentele celor trei scripturi, fiindcă ele nu intră
în amprenta motorului. Un test care doar aplică un criteriu fixat în contract poate
să nu aibă predicții, dacă o spune (`putere-1.md`, secțiunea 6).

## YARA pe agent

Compară protocolul de azi cu trei variante în care agentul rulează el regulile
YARA: câți octeți pleacă, cât timp și câtă memorie costă pe endpoint. E un termen de
comparație, nu o schimbare de protocol. Se face offline, tot în doi pași:

| Scriptul | Ce citește | Ce scrie |
|---|---|---|
| [yara_agent.py](yara_agent.py) | fișierele corpusului, pe gazdă | `<eticheta>-dovezi.csv`, `-timpi.csv`, `-incarcare.csv` și `-vederi.csv` |
| [yara_agent_bilant.py](yara_agent_bilant.py) | dovezile, vederile și verdictele oracolului | `<eticheta>-bilant.csv`: octeții fiecărei variante, pe braț și pe endpoint |

Prima pre-înregistrare e [yara-agent-1.md](yara-agent-1.md). Timpii nu ies la fel de
două ori, deci se publică amândouă rulările, iar celelalte tabele trebuie să iasă
identice.
