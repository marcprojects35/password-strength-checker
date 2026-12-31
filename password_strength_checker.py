#!/usr/bin/env python3
"""Avalia a força de uma senha localmente, sem rede e sem ecoar a senha.

A conta ingênua (comprimento x tamanho do alfabeto) chama ``P@ssw0rd2024!``
de forte. Ela não é: é uma palavra comum com leetspeak e um ano no fim, e
qualquer dicionário de ataque tenta isso nos primeiros segundos. Por isso a
entropia aqui é a entropia *efetiva*: a base pelo alfabeto menos penalidades
pelos padrões que um atacante tenta primeiro — senha comum (inclusive com
leetspeak), sequência, caminho de teclado, repetição, ano e palavra do seu
contexto (seu nome, sua empresa, seu time).

Uso:
    python password_strength_checker.py            # pede a senha sem ecoar
    echo 'minha-senha' | python password_strength_checker.py --stdin
    python password_strength_checker.py --context marco --context acme

A senha nunca é aceita como argumento de linha de comando: argumento aparece
no histórico do shell e na lista de processos. Saída 0 se a nota atinge o
mínimo (padrão 60), 1 se fica abaixo, 2 para erro de uso — dá para usar em
script de cadastro ou de rotação de credencial.
"""

from __future__ import annotations

import argparse
import getpass
import json
import math
import os
import re
import sys
from dataclasses import asdict, dataclass, field

# Senhas e palavras que aparecem no topo de qualquer lista de vazamento.
# A lista é curta de propósito: ela cobre o que um atacante tenta primeiro,
# não substitui uma checagem contra base de vazamentos (ex.: HIBP).
COMMON = {
    "123456", "123456789", "12345", "12345678", "1234567", "123123",
    "111111", "1234567890", "senha", "senha123", "password", "passw0rd",
    "qwerty", "qwerty123", "abc123", "admin", "administrador", "letmein",
    "welcome", "monkey", "dragon", "football", "baseball", "iloveyou",
    "sunshine", "princess", "superman", "batman", "login", "master",
    "shadow", "ashley", "michael", "ninja", "mustang", "access",
    "futebol", "flamengo", "corinthians", "palmeiras", "saopaulo",
    "brasil", "amor", "deus", "jesus", "maria", "joao", "familia",
    "felicidade", "vitoria", "guerreiro", "estrela", "computer",
    "internet", "secret", "segredo", "mudar123", "trocar123",
    "empresa", "usuario", "cliente", "suporte", "teste123",
}

LEET = str.maketrans({"@": "a", "0": "o", "1": "i", "3": "e", "4": "a",
                      "5": "s", "7": "t", "$": "s", "!": "i", "+": "t"})

KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"]


@dataclass
class Finding:
    code: str
    message: str
    penalty_bits: float


@dataclass
class Report:
    score: int                 # 0-100
    level: str                 # muito fraca ... muito forte
    length: int
    pool_size: int
    base_entropy_bits: float
    effective_entropy_bits: float
    crack_times: dict[str, str]
    findings: list[Finding] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)


def normalize(password: str) -> str:
    """Minúsculas + desfaz leetspeak: 'P@ssw0rd' vira 'password'."""
    return password.lower().translate(LEET)


def pool_size(password: str) -> int:
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(not c.isalnum() and not c.isspace() for c in password):
        pool += 32
    if any(c.isspace() for c in password):
        pool += 1
    if any(ord(c) > 127 for c in password):
        pool += 50
    return max(pool, 1)


def _runs(password: str) -> list[str]:
    """Trechos em sequência (abc, 321) ou caminho de teclado (qwerty)."""
    found: list[str] = []
    lowered = password.lower()
    alphabets = ["abcdefghijklmnopqrstuvwxyz", "0123456789"] + KEYBOARD_ROWS
    for alphabet in alphabets:
        for source in (alphabet, alphabet[::-1]):
            start = 0
            while start < len(lowered):
                end = start + 1
                while end < len(lowered):
                    pos = source.find(lowered[end - 1])
                    if pos < 0 or pos + 1 >= len(source) \
                            or source[pos + 1] != lowered[end]:
                        break
                    end += 1
                if end - start >= 3:
                    found.append(lowered[start:end])
                    start = end
                else:
                    start += 1
    # A mesma sequência aparece em vários alfabetos (123 em dígitos e na
    # fileira do teclado): fica só a maior de cada trecho.
    unique: list[str] = []
    for run in sorted(found, key=len, reverse=True):
        if not any(run in kept for kept in unique):
            unique.append(run)
    return unique


def _repeated_pattern(password: str) -> str | None:
    for size in range(1, len(password) // 2 + 1):
        block = password[:size]
        if block * (len(password) // size) == password[:size * (len(password) // size)] \
                and len(password) >= size * 2:
            return block
    return None


def format_duration(seconds: float) -> str:
    if seconds < 1:
        return "menos de 1 segundo"
    if seconds > 10_000_000 * 365.25 * 24 * 3600:
        return "mais de 10 milhões de anos (na prática, nunca)"
    units = [("ano", 365.25 * 24 * 3600), ("dia", 24 * 3600),
             ("hora", 3600), ("minuto", 60), ("segundo", 1)]
    for name, size in units:
        if seconds >= size:
            value = seconds / size
            if value >= 1000:
                return f"{value:,.0f} {name}s".replace(",", ".")
            plural = "s" if round(value) >= 2 else ""
            return f"{value:,.0f} {name}{plural}".replace(",", ".")
    return "menos de 1 segundo"


def crack_times(effective_bits: float) -> dict[str, str]:
    """Tempo médio (metade do espaço) em três cenários de ataque."""
    guesses = 2 ** max(effective_bits - 1, 0)
    scenarios = {
        "online com bloqueio (10/min)": 10 / 60,
        "offline, hash lento tipo bcrypt (10 mil/s)": 10_000,
        "offline, hash rápido em GPU (10 bilhões/s)": 10_000_000_000,
    }
    return {name: format_duration(guesses / rate)
            for name, rate in scenarios.items()}


def analyze(password: str, context: list[str] | None = None) -> Report:
    if not password:
        raise ValueError("senha vazia")
    findings: list[Finding] = []
    normalized = normalize(password)
    pool = pool_size(password)
    base = len(password) * math.log2(pool)

    def penalize(code: str, message: str, bits: float) -> None:
        findings.append(Finding(code, message, round(bits, 1)))

    # 1. Senha comum — exata, com leetspeak, ou como miolo da senha.
    # Só as letras: 'P@ssw0rd2024!' vira 'passwordi' — a palavra comum
    # seguida de ano e símbolo continua sendo a palavra comum.
    alpha = re.sub(r"[^a-z]", "", normalized)
    common_hit = None
    for word in sorted(COMMON, key=len, reverse=True):
        if len(word) < 4:
            continue
        if alpha == word or (
                (alpha.startswith(word) or alpha.endswith(word))
                and len(alpha) - len(word) <= 3):
            common_hit = word
            break
    if common_hit:
        penalize("common",
                 f"é a senha comum '{common_hit}' com enfeite em volta "
                 f"(leetspeak, ano, símbolo não escondem ela)",
                 base * 0.72)
    else:
        for word in sorted(COMMON, key=len, reverse=True):
            if len(word) >= 5 and word in normalized:
                penalize("common-word",
                         f"contém a palavra comum '{word}'", 18)
                break

    # 2. Palavra do seu contexto: nome, empresa, time, cidade.
    for word in context or []:
        clean = normalize(word.strip())
        if len(clean) >= 3 and clean in normalized:
            penalize("context",
                     f"contém '{word}', palavra do seu contexto", 20)

    # 3. Sequências e caminhos de teclado.
    for run in _runs(password):
        penalize("sequence", f"sequência previsível '{run}'",
                 4 + 2 * (len(run) - 3))

    # 4. Repetição: mesmo caractere ou bloco repetido.
    for match in re.finditer(r"(.)\1{2,}", password):
        penalize("repeat-char",
                 f"caractere repetido em '{match.group(0)}'",
                 2 * (len(match.group(0)) - 2))
    block = _repeated_pattern(password)
    if block and len(block) > 1:
        penalize("repeat-block", f"bloco '{block}' repetido", base * 0.4)

    # 5. Ano no fim (ou em qualquer lugar): 19xx/20xx.
    year = re.search(r"(19|20)\d{2}", password)
    if year:
        penalize("year", f"contém o ano {year.group(0)}", 8)

    # 6. Curta demais, independente do alfabeto.
    if len(password) < 8:
        penalize("short", f"só {len(password)} caracteres", 10)
    elif len(password) < 12:
        penalize("short", f"{len(password)} caracteres é pouco hoje", 4)

    penalty = sum(f.penalty_bits for f in findings)
    effective = max(0.0, base - penalty)

    score = int(round(100 * (1 - math.exp(-effective / 45))))
    if effective < 28:
        level = "muito fraca"
    elif effective < 40:
        level = "fraca"
    elif effective < 60:
        level = "razoável"
    elif effective < 80:
        level = "forte"
    else:
        level = "muito forte"

    suggestions: list[str] = []
    if len(password) < 14:
        suggestions.append(
            "alongue: 4 ou 5 palavras aleatórias separadas por hífen "
            "batem qualquer senha curta cheia de símbolo")
    if any(f.code.startswith("common") for f in findings):
        suggestions.append(
            "troque a palavra comum — leetspeak e ano no fim não escondem ela")
    if any(f.code in ("sequence", "repeat-char", "repeat-block")
           for f in findings):
        suggestions.append("quebre sequências e repetições: são o primeiro "
                           "padrão que um dicionário de ataque tenta")
    if any(f.code == "context" for f in findings):
        suggestions.append("tire nome, empresa e time da senha: isso está "
                           "no seu perfil público")
    if not suggestions:
        suggestions.append("guarde num gerenciador de senhas e não reuse "
                           "em outro serviço")

    return Report(
        score=score, level=level, length=len(password), pool_size=pool,
        base_entropy_bits=round(base, 1),
        effective_entropy_bits=round(effective, 1),
        crack_times=crack_times(effective),
        findings=findings, suggestions=suggestions)


def print_report(report: Report) -> None:
    print(f"Nota: {report.score}/100 — {report.level}")
    print(f"Comprimento: {report.length} caracteres | "
          f"alfabeto: {report.pool_size} símbolos")
    print(f"Entropia: {report.base_entropy_bits:.1f} bits pela conta "
          f"ingênua, {report.effective_entropy_bits:.1f} bits efetivos "
          f"depois dos padrões")
    if report.findings:
        print("\nO que derruba a sua senha:")
        for finding in report.findings:
            print(f"  - {finding.message} (-{finding.penalty_bits:.1f} bits)")
    print("\nTempo médio para quebrar:")
    for scenario, duration in report.crack_times.items():
        print(f"  {scenario}: {duration}")
    print("\nPara melhorar:")
    for suggestion in report.suggestions:
        print(f"  - {suggestion}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Avalia a força de uma senha localmente, sem rede.")
    parser.add_argument("--stdin", action="store_true",
                        help="lê a senha da entrada padrão (uma linha)")
    parser.add_argument("--env", metavar="VAR",
                        help="lê a senha da variável de ambiente VAR")
    parser.add_argument("--context", action="append", default=[],
                        metavar="PALAVRA",
                        help="palavra do seu contexto (nome, empresa, "
                             "time); pode repetir")
    parser.add_argument("--min-score", type=int, default=60,
                        help="nota mínima para sair com código 0 (padrão 60)")
    parser.add_argument("--json", action="store_true",
                        help="imprime o relatório em JSON (sem a senha)")
    args = parser.parse_args(argv)

    try:
        if args.stdin:
            password = sys.stdin.readline().rstrip("\n")
        elif args.env:
            password = os.environ.get(args.env, "")
            if not password:
                print(f"variável {args.env} vazia ou ausente", file=sys.stderr)
                return 2
        else:
            password = getpass.getpass("Digite a senha (não aparece): ")
        report = analyze(password, context=args.context)
    except (ValueError, EOFError, KeyboardInterrupt) as exc:
        print(f"erro: {exc or 'entrada interrompida'}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(asdict(report), ensure_ascii=False, indent=2))
    else:
        print_report(report)
    return 0 if report.score >= args.min_score else 1


if __name__ == "__main__":
    raise SystemExit(main())
