
# Pink Cyber 4.0

Antivírus experimental independente para Windows.

## Recursos

- Análise de arquivos e pastas.
- Varredura de unidades locais fixas e removíveis.
- Cálculo de SHA-256.
- Verificação de assinaturas locais.
- Regras YARA opcionais.
- Heurísticas estáticas conservadoras.
- Triagem explicável de risco.
- Quarentena com verificação de integridade.
- Restauração de arquivos.
- Monitoramento de uma pasta escolhida.
- Inventário informativo de processos.
- Relatórios JSON.

## Instalação

Instale Python 3.11 e execute:

    python -m pip install -r requirements.txt

## Inicialização

    python run_gui.py

## Testes

    python -m unittest discover -s tests -v

## Limitações importantes

O Pink Cyber 4.0 é um projeto experimental.

A triagem inteligente é baseada em heurísticas locais. Não é um modelo
de inteligência artificial treinado.

O monitoramento observa somente a pasta escolhida pelo usuário.
Não é um filtro de sistema de arquivos e não bloqueia a execução
de programas.

A varredura não garante detecção de todas as ameaças.

Não substitui um antivírus profissional nem o Microsoft Defender.
