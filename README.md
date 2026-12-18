# Detection Engineering & Triage: Windows Registry Run Key Persistence (MITRE ATT&CK T1547.001)

## 1. Obiettivo del Progetto
Progettazione, implementazione e validazione end-to-end di una pipeline di rilevamento SIEM per individuare tentativi di persistenza tramite chiavi di registro `Run` su endpoint Windows, colmando un *detection gap* nelle regole predefinite di Wazuh.

---

## 2. Architettura del Laboratorio
* **SIEM Manager:** Wazuh Server v4.14.11 su VM Ubuntu Linux (Microsoft Azure)
* **Endpoint Monitorato:** Windows (`Sandroputer`, Agent ID `001`)
* **Telemetria Raccolta:** Sysmon (configurazione *SwiftOnSecurity*) inoltrata tramite canale `Microsoft-Windows-Sysmon/Operational` (`eventchannel`)
* **Framework di Riferimento:** MITRE ATT&CK — **T1547.001** (*Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder*)

---

## 3. Analisi del Detection Gap e Tuning della Regola
Durante i test iniziali, la creazione di un valore sotto `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` veniva registrata localmente da **Sysmon Event ID 13** (*RegistryEvent - Value Set*) e ricevuta dal Manager Wazuh, ma classificata dalle regole predefinite (`61615` / `92300`) con **gravità `0`**, risultando invisibile nella dashboard degli allarmi.

### Engineering & Troubleshooting Notes
1. **Rule Chaining (`<if_sid>`):** Poiché Wazuh valuta un albero gerarchico di regole Sysmon (`61615` e sotto-regole `92300–92309`), la regola custom `100010` (gravità `10`) è stata agganciata esplicitamente all'intera famiglia padre per intercettare l'evento.
2. **Normalizzazione del percorso decodificato:** L'analisi dei log grezzi (`archives.json`) ha evidenziato che il decoder `windows_eventchannel` trasmette i separatori di registro con doppio backslash (`CurrentVersion\\Run`). La regex PCRE2 è stata calibrata con `(?i)CurrentVersion.+Run` per garantire il match indipendentemente dall'escaping e dal case.

Il codice completo della regola è disponibile in [`rules/local_rules.xml`](rules/local_rules.xml).

---

## 4. Simulazione dell'Attacco (Adversary Emulation)
Per validare la regola in sicurezza senza alterare binari di sistema, è stata simulata l'aggiunta di un eseguibile all'avvio automatico dell'utente corrente tramite PowerShell, seguita da immediata rimozione:

```powershell
# Inserimento chiave di persistenza simulata
New-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" `
  -Name "AggiornamentoSistema" `
  -Value "C:\Windows\System32\calc.exe" `
  -PropertyType String -Force

# Rimozione immediata (Cleanup)
Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" `
  -Name "AggiornamentoSistema"
```

---

## 5. Rilevamento e Triage SOC (Evidenze)

### Alert nella Dashboard Wazuh
La regola custom **`100010`** (Level `10`) si è attivata sull'endpoint `Sandroputer` entro 30 secondi dall'esecuzione del comando:

![Wazuh Alert Table](screenshots/01-wazuh-alert-table.png)

### Telemetria Endpoint (Sysmon Event ID 13)
L'ispezione dei campi `data.win.eventdata` conferma l'origine del comando e il percorso esatto modificato nel registro:

* **Host / Agent:** `Sandroputer` (`agent.id: 001`)
* **Sysmon Event ID:** `13` (`SetValue`)
* **Processo Padre (`Image`):** `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` (`ProcessId: 7864`)
* **Chiave Modificata (`TargetObject`):** `HKU\S-1-5-21-1914498403-2746060315-3796224276-1001\Software\Microsoft\Windows\CurrentVersion\Run\AggiornamentoSistema`
* **Payload Associato (`Details`):** `C:\Windows\System32\calc.exe`

![Sysmon Event Details](screenshots/02-sysmon-event-details.png)

### Classificazione SIEM e Mapping MITRE ATT&CK
La parte finale del documento JSON mostra il trigger della regola personalizzata e l'associazione alla tecnica MITRE:

* **Rule ID / Severity:** `100010` — Level `10` (High)
* **Rule Groups:** `local, sysmon, persistence`
* **MITRE ATT&CK:** `T1547.001`

![Wazuh Rule and MITRE Classification](screenshots/03-wazuh-rule-mitre.png)

---

## 6. Playbook di Risposta (Containment & Remediation)
In uno scenario reale di produzione, al rilevamento della regola `100010` l'analista SOC esegue i seguenti passaggi:
1. **Verifica Legittimità:** controllare se `Image` appartiene a un installer approvato o a un interprete di script (`powershell.exe`, `cmd.exe`, `reg.exe`, `mshta.exe`).
2. **Analisi del Binario Puntato:** verificare hash SHA256 e firma digitale del file indicato in `Details` su piattaforme di Threat Intelligence (es. VirusTotal) e controllare eventuali connessioni di rete generate dal `ProcessId` sorgente.
3. **Containment:** isolare l'host tramite EDR/agent se il payload è malevolo e terminare i processi figli associati.
4. **Eradication:** rimuovere la chiave di registro malevola (`Remove-ItemProperty`) e il binario su disco, verificando che non esistano altre voci di persistenza (Scheduled Tasks o servizi).
