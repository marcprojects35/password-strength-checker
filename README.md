# password-strength-checker

Avalia a força da sua senha em Python, só com a biblioteca padrão, sem rede
e sem ecoar a senha em nenhum lugar — e, principalmente, **sem chamar de
forte a senha que só parece forte**.

## O problema

O medidor ingênuo conta comprimento e tipos de caractere. Por essa conta,
`P@ssw0rd2024!` tem 85 bits de entropia e passa em qualquer formulário.
Na prática ela é a palavra `password` com leetspeak, um ano e um símbolo —
exatamente o que um dicionário de ataque tenta nos primeiros segundos.
Força de verdade não é o tamanho do alfabeto: é o quanto a sua senha foge
dos padrões que o atacante já conhece.

## Uso

```bash
# pede a senha sem ecoar no terminal (recomendado)
python password_strength_checker.py

# informa palavras do seu contexto para penalizar nome, empresa, time
python password_strength_checker.py --context marco --context acme

# para script: lê da entrada padrão ou de variável de ambiente
echo 'minha-senha' | python password_strength_checker.py --stdin
SENHA='...' python password_strength_checker.py --env SENHA --json
```

Saída do exemplo acima, com a senha "forte" do formulário:

```
Nota: 30/100 — muito fraca
Entropia: 85.2 bits pela conta ingênua, 15.8 bits efetivos depois dos padrões
  - é a senha comum 'password' com enfeite em volta (-61.4 bits)
  - contém o ano 2024 (-8.0 bits)
Tempo médio para quebrar:
  offline, hash rápido em GPU (10 bilhões/s): menos de 1 segundo
```

E uma frase-senha de 4 palavras (`cavalo-bateria-grampo-correto-42`):
nota 99/100, muito forte. Comprimento ganha de símbolo, sempre.

## Decisões técnicas

- **Entropia efetiva, não ingênua.** A base é comprimento × log₂(alfabeto),
  mas cada padrão conhecido desconta bits: senha comum (inclusive com
  leetspeak desfeito antes de comparar — `P@ssw0rd` vira `password`),
  sequência (`abc`, `321`), caminho de teclado (`qwerty`), repetição,
  ano e palavra do seu contexto. O relatório mostra os dois números para
  você ver o tamanho do desconto.
- **A senha nunca é argumento.** Argumento de linha de comando aparece no
  histórico do shell e na lista de processos de qualquer usuário da
  máquina. A entrada é prompt sem eco (`getpass`), `--stdin` ou `--env`, e
  a senha não aparece na saída — nem no `--json`.
- **Tempo de quebra em três cenários.** Online com bloqueio (10/min),
  offline com hash lento tipo bcrypt (10 mil/s) e offline com hash rápido
  em GPU (10 bilhões/s). É a diferença entre "o site me protege" e "o
  banco vazou": a mesma senha vive anos num cenário e segundos no outro.
- **Código de saída para automação.** `0` se a nota atinge o mínimo
  (`--min-score`, padrão 60), `1` se fica abaixo, `2` para erro de uso.
  Dá para travar um script de cadastro ou de rotação de credencial.
- **Offline de verdade.** Nenhuma chamada de rede: testar a sua senha num
  site aleatório é entregar a sua senha para um site aleatório.

## Trade-offs

- A lista de senhas comuns é curta e embutida no arquivo — ela cobre o que
  um atacante tenta primeiro, não substitui uma checagem contra base de
  vazamentos (como a do Have I Been Pwned) num cadastro real.
- A entropia de frase-senha é um teto otimista: palavras de dicionário não
  são caracteres aleatórios. Mesmo descontando isso, 4–5 palavras aleatórias
  seguem muito acima de qualquer senha curta com símbolo.
- As penalidades são heurísticas calibradas para ordenar senhas, não uma
  medição física. Use a nota para comparar e melhorar, não como garantia.

## Testes

```bash
python -m unittest discover -s tests -v   # ou: python -m pytest -q
```

12 testes cobrem senha comum, leetspeak com ano, frase-senha contra senha
curta complexa, sequência e caminho de teclado, palavra de contexto,
bloco repetido, e a CLI garantindo que a senha nunca aparece na saída.
