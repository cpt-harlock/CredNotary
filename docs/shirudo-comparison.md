# Confronto CredNotary vs Shirudo (shirudo.dev)

Analisi fatta il 23 dicembre 2026, dopo la matrice CVE con 6 exploit funzionanti.
Risposta breve: **sì, il confronto ha senso, ma è complementare, non competitivo** —
Shirudo è una piattaforma di *mitigation delivery*, CredNotary è un *detector*;
nessuna delle CVE della nostra matrice ha un upatch pubblico nel registro Shirudo,
e un upatch Shirudo non è eseguibile nella nostra VM minimale, quindi il confronto
resta documentale (nessuna run `DEFENSE=shirudo` nell'harness).

## Che cos'è Shirudo

[Shirudo](https://github.com/shirudo-dev/shirudo) (OpenAI + Cisco) è una
piattaforma BPF per distribuire **upatch firmati** — piccoli programmi BPF che
bloccano o rilevano un path vulnerabile nel kernel o in un'applicazione —
senza reboot, fino a quando la macchina non riceve la fix reale. Il registro
pubblico dei sorgenti è
[copper-helm/upatch-registry](https://github.com/copper-helm/upatch-registry)
(con indice su [upatch.dev](https://upatch.dev)).

Componenti relevantes per il confronto:

- **Loader firmato e `bpf()` ristretto**: solo loader firmati con chiave
  fidata possono caricare BPF; il lockdown di `bpf()` è parte del modello.
- **Firma e distribuzione**: ogni upatch va buildato (clang 23), firmato con
  la propria chiave shirudo, pushato su un OCI registry e distribuito da un
  operator host (`shirudo bpm push/tree append`); le macchine lo pullano entro
  circa un minuto.
- **TPM** per il trust del loader.

## Copertura del registro pubblico vs la nostra matrice

Il registro contiene **102 upatch** (`upatches/cve-*`). Confrontati con tutte le
CVE della nostra matrice — CVE-2025-21702, CVE-2025-21756, CVE-2024-1086,
CVE-2022-0492, CVE-2026-64531, CVE-2022-2588 (le 6 funzionanti), CVE-2023-0386
(negativo), CVE-2026-31431 (Copy Fail, negativo), CVE-2022-0185, CVE-2022-2602,
CVE-2022-32250, kernelCTF 23111/53361 — **nessuna sovrapposizione**.
Anche CVE-2026-31431, citata nella doc Shirudo, non ha un upatch nel registro.

## Perché non è eseguibile nella nostra VM

Un upatch non è un programma BPF standalone: richiede build con clang 23,
firma con chiave shirudo, OCI registry e operator host `shirudo bpm`. La nostra
VM busybox minimale non ha né il loader né la catena di firma, quindi una run
`DEFENSE=shirudo` nell'harness `tests/cve-matrix.sh` non è fattibile. Il
confronto resta documentale.

## Confronto concettuale

| Asse | CredNotary | Shirudo |
| --- | --- | --- |
| Ruolo | **Detection**: rileva compromissione delle credenziali e dell'integrità (CRED_TAMPER, UMH_EXEC_BLOCKED, UNAUTH_COMMIT) e può uccidere il processo | **Mitigation**: blocca il path vulnerabile (es. upatch CVE-2025-24813: `-EPERM` a `lsm/inode_create`/`lsm/file_open` per `java` nella work dir di Tomcat) finché non arriva la fix |
| Fiducia nel loader | `-S` seal: il loader è sigillato sul TPM, il pin directory resta in mano al loader | Firma digitale dell'upatch + loader firmato; `bpf()` ristretto ai loader fidati |
| Copertura | Generica sulle classi di attacco (G1–G4), non per singola CVE | Puntuale per singola CVE; non rileva se il path non è coperto |
| Reazione | Alert + kill del processo (kill mode) | Refusal (`-EPERM`) della syscall/operazione vulnerabile |
| Requisito | Kernel con BTF, LSM BPF | Shirudo operator host, chiavi, OCI registry, clang 23 |

## Convivenza

I due approcci **coesistono sullo stesso stack**: entrambi usano programmi
BPF LSM sugli stessi hook. Gli upatch Shirudo propagano il `-EPERM` di un
programma precedente sullo stesso hook (lo stesso comportamento che CredNotary
usa per non rompere la catena LSM), quindi un upatch Shirudo che blocca un path
e il detector CredNotary possono essere caricati insieme: Shirudo ferma
exploit noti prima che partano, CredNotary rileva (e optionally uccide) ciò che
passa comunque, come mostrano i casi in cui LKRG non rileva (OVSwrap
G2, DirtyCred G3).

## Conclusione

Il confronto con Shirudo vale come **complemento architetturale**, non come
alternativa da testare in VM: dove Shirudo copre una CVE, mitiga il path; dove
non copre (tutta la nostra matrice), CredNotary resta l'unico strato che rileva.
La lesson per CredNotary: il modello di trust del loader (seal TPM con `-S`)
è l'analogo della firma degli upatch Shirudo, e la catena LSM che propaga i
refusal va preservata in entrambe le direzioni.
