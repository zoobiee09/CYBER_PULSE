/** Plain-language text for the pop-ups. Written for someone who is not a security expert. */

export const TECHNIQUE_PLAIN: Record<string, string> = {
  "T1110.001": "Trying password after password until one works.",
  "T1110.003": "Trying one common password against many different accounts.",
  "T1078": "Getting in with a real, working account, so the activity looks legitimate.",
  "T1078.001": "Logging in with the factory password the device shipped with.",
  "T1021.004": "Using SSH, the remote login tool for servers, to move to other machines.",
  "T1105": "Downloading attack tools onto a machine that was broken into.",
  "T1571": "Talking through an unusual network door (port) that the office never uses.",
  "T1059.001": "Running hidden or scrambled PowerShell commands.",
  "T1567.002": "Copying stolen files to a cloud storage account.",
  "T1048": "Sending a large amount of data out through an unexpected route.",
  "T1039": "Copying large amounts of files from shared network drives.",
  "T1036": "Disguising a malicious file or program to look harmless.",
  "T1071": "Taking orders from the attacker through normal-looking network traffic.",
  "T1046": "Scanning the network to find more computers to attack.",
};

export const KIND_PLAIN: Record<string, string> = {
  failed_login_spike: "Far more failed logins from one place than this network ever sees in a few minutes.",
  success_after_failures: "After the burst of guesses, one login worked. The account is probably compromised.",
  unknown_source_ip: "This person logged in from an address they have never used before.",
  off_hours_activity: "Activity well outside this person's usual working hours.",
  exfil_volume: "This computer sent far more data out than it normally does: possible data theft.",
  beaconing: "Connections at clockwork intervals to the same outside server: a hacked device checking in for orders.",
  non_standard_port: "Traffic through a network port that never appears in normal activity.",
  internal_scan: "One device contacted many others within minutes, looking for its next target.",
  suspicious_process: "A risky program started on a machine for the first time.",
};

export const METRIC_PLAIN: Record<string, string> = {
  "Events seen": "How many activity records have streamed in so far: logins, network connections and programs started.",
  "Failed logins": "Wrong-password attempts. A handful is normal; dozens in minutes is an attack.",
  "Data sent out": "Total data leaving the network in this replay, in megabytes.",
  Alerts: "Patterns that break the learned normal behaviour. Each one appears the moment it is spotted.",
  "Threat level": "Normal until something is flagged, then set by the threat intel agent after it investigates.",
};

export const AGENT_PLAIN: Record<string, string> = {
  telemetry: "Reads every record as it arrives and runs nine checks against a week of normal behaviour. Fixed rules, no AI.",
  threat_intel: "Connects the alerts into one story, checks attacker watchlists and names each MITRE ATT&CK technique. Uses AI, but only sees codes instead of real names.",
  ir_executive: "Writes the smallest set of actions that stops the attack, in the right order, with undo notes. Uses AI.",
  human_approval: "Blocking an outside attacker happens at once. Cutting a device off or switching off a login waits for you.",
  antibody_executor: "Carries out the approved actions through guarded tools that refuse to touch critical systems.",
};

export const ACTION_PLAIN: Record<string, string> = {
  block_ip: "Stops all traffic to and from this outside address at the firewall. Low impact: only the attacker loses access.",
  kill_process: "Force-stops this program on the affected computer.",
  add_watchlist: "Puts this account or device under closer watch. Nothing is blocked.",
  isolate_host: "Cuts this computer or device off the network, except for the security team. Its user can't work until it's released.",
  disable_user: "Switches off this login and ends its sessions. The person can't sign in until it's re-enabled.",
  revoke_token: "Cancels this access token, so apps using it stop working.",
};

export const STATUS_PLAIN: Record<string, string> = {
  executed: "Carried out in the safe practice environment.",
  dry_run: "Dry-run mode: recorded what would happen without doing it.",
  skipped: "Held back because you chose safe actions only.",
  blocked_by_guardrail: "Refused by a safety rule the AI can't override.",
  failed: "The action could not be completed.",
  planned: "Planned, waiting to run.",
};

export const SCENARIO_HINT: Record<string, string> = {
  bruteforce: "Watch for: a wall of red failed logins, then a breach, then a tool download.",
  exfil: "Watch for: a 2 a.m. login, a file-copying tool, and gigabytes leaving the building.",
  iot: "Watch for: password guesses on a camera, clockwork check-ins with the attacker, then a scan of the office.",
  clean: "Watch for: nothing. A calm green trace, no alerts, and the AI is never called.",
};
