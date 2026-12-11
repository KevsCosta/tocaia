// Recorte do MITRE ATT&CK (Enterprise) usado pelas regras da Tocaia.
// https://attack.mitre.org/

export const TACTICS = [
  { id: 'TA0043', name: 'Reconnaissance', pt: 'Reconhecimento' },
  { id: 'TA0001', name: 'Initial Access', pt: 'Acesso inicial' },
  { id: 'TA0002', name: 'Execution', pt: 'Execução' },
  { id: 'TA0003', name: 'Persistence', pt: 'Persistência' },
  { id: 'TA0004', name: 'Privilege Escalation', pt: 'Escalada de privilégio' },
  { id: 'TA0006', name: 'Credential Access', pt: 'Acesso a credenciais' },
];

export const TECHNIQUES = {
  'T1595.002': { name: 'Active Scanning: Vulnerability Scanning', tactic: 'TA0043' },
  'T1595.003': { name: 'Active Scanning: Wordlist Scanning', tactic: 'TA0043' },
  'T1190': { name: 'Exploit Public-Facing Application', tactic: 'TA0001' },
  'T1078': { name: 'Valid Accounts', tactic: 'TA0001' },
  'T1078.003': { name: 'Valid Accounts: Local Accounts', tactic: 'TA0001' },
  'T1059.004': { name: 'Command and Scripting Interpreter: Unix Shell', tactic: 'TA0002' },
  'T1505.003': { name: 'Server Software Component: Web Shell', tactic: 'TA0003' },
  'T1136.001': { name: 'Create Account: Local Account', tactic: 'TA0003' },
  'T1548.003': { name: 'Abuse Elevation Control Mechanism: Sudo and Sudo Caching', tactic: 'TA0004' },
  'T1110.001': { name: 'Brute Force: Password Guessing', tactic: 'TA0006' },
  'T1110.003': { name: 'Brute Force: Password Spraying', tactic: 'TA0006' },
};

export const tacticOf = (techniqueId) => TECHNIQUES[techniqueId]?.tactic;

export const tacticOrder = (tacticId) => TACTICS.findIndex((t) => t.id === tacticId);

export const techniqueUrl = (id) => `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`;
