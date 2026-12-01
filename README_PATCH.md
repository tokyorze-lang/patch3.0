# Pink Cyber 3.0 — Full System Scan + Quarantine

## Novidades
- Botão **FULL PC SCAN** na tela inicial.
- Varredura recursiva das unidades locais fixas e removíveis do Windows.
- Análise somente leitura: não executa arquivos nem modifica conteúdo durante a varredura.
- Não segue links simbólicos/junctions e ignora `$Recycle.Bin` e `System Volume Information`.
- Classificação indicativa: `MALICIOUS?`, `SUSPICIOUS` e `REVIEW`.
- Seleção manual dos itens para isolamento.
- Quarentena em `%LOCALAPPDATA%\\PinkCyber\\Quarantine`, com SHA-256 e manifesto.
- Tela **Quarantine Center** para restaurar arquivos com verificação de integridade.
- Bloqueio de quarentena para arquivos em diretórios críticos do Windows e Program Files.

## Instalação no GitHub
1. Extraia o ZIP.
2. No repositório `pinkcyber2`, envie os arquivos mantendo os caminhos.
3. Substitua `pink_cyber/scanner.py` e `pink_cyber/gui.py`.
4. Adicione `pink_cyber/quarantine.py`.
5. Atualize `.github/workflows/build-windows.yml`.
6. Faça Commit changes e aguarde Actions.
7. Baixe o artefato `PinkCyber-Windows-EXE`.

## Uso
1. Abra `PinkCyber.exe`.
2. Clique em **FULL PC SCAN** e confirme.
3. Aguarde. A análise pode levar horas, dependendo dos discos.
4. Revise os resultados; selecione os itens que deseja isolar.
5. Clique em **ISOLATE SELECTED FILES**.
6. Use **QUARANTINE CENTER** para revisar ou restaurar.

## Limites e segurança
- A varredura cobre unidades locais fixas e removíveis detectadas pelo Windows; unidades de rede e mídias ópticas são excluídas.
- Pastas protegidas podem ser inacessíveis mesmo com permissões elevadas.
- Não há detecção perfeita; falsos positivos e falsos negativos são possíveis.
- Indicadores YARA/heurísticos não comprovam malware; por isso, a quarentena exige seleção e confirmação do usuário.
- Arquivos em Windows/Program Files não podem ser isolados pela interface para evitar danos ao sistema.
- Quarentena move o arquivo para uma pasta dedicada e permite restaurá-lo; não é proteção em tempo real nem substitui antivírus profissional.
