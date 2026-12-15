"""
Regulile YARA timpurii: care reguli pot rula la T2, pe reconstrucția rară.
==========================================================================

La T2 serverul are doar câteva regiuni din fișier, puse la locul lor, cu zerouri
în rest. O regulă poate rula acolo dacă o potrivire pe reconstrucție înseamnă
sigur o potrivire pe fișierul întreg (contracts/PROTOCOL.md §3.1). Invers nu se
cere: la T2 tăcerea nu decide nimic.

Modulul citește textul regulii și răspunde la prima jumătate a garanției: găsirea
mai multor șiruri nu are voie să stingă regula. A doua jumătate, că potrivirile
stau în octeții primiți, o verifică yara_scan.scan_regions după scanare. YARA
raportează unde a găsit șirurile, dar nu și ce octeți a citit condiția la o
poziție dată; pe aceia îi urmărește reads_received, din citirile regulii.

Cum judecă o condiție
---------------------
Fiecare parte a condiției e de unul dintre trei feluri:

    Exact    un întreg care iese la fel pe reconstrucție și pe fișier: o
             constantă, mărimea fișierului, octeți citiți la o poziție dată
             (dacă au fost primiți)
    Count    un întreg care poate doar să crească odată cu octeții primiți:
             numărul de apariții ale unui șir
    Holds    adevărat pe reconstrucție → adevărat pe fișier

and și or păstrează Holds. O comparație între două valori Exact e Holds cu orice
operator; un Count e Holds doar comparat „cel puțin”. Orice altceva nu are fel,
deci regula rămâne la T3.

De ce o listă de forme admise, nu una de forme interzise
--------------------------------------------------------
O regulă timpurie trimisă greșit la T3 costă octeți. Una de la T3 luată greșit
drept timpurie ar putea da malițios unde oracolul nu dă. O formă la care nu
ne-am gândit trebuie deci să cadă de partea T3, fără să o numească cineva.

Modulele (pe, hash, math, dotnet) rămân la T3, și câmpurile de antet: YARA nu
spune din ce octeți a citit un câmp, deci nu avem cum verifica dacă au fost
primiți. În rulesetul fixat, module folosesc 189 de reguli din 4730.

O expresie regulată cu fullword rămâne și ea la T3. YARA alege o singură lungime
a potrivirii și abia apoi se uită dacă e cuvânt întreg, iar alegerea poate
depinde de octeți oricât de departe: /ab(-x+-z+)?/ fullword găsește „ab” în
„ab-x” tăiat acolo, dar nu în „ab-xx-zzQ”, unde alege tot „ab-xx-zz”.

Gramatica urmată e a lui libyara 4.5.4 (libyara/grammar.y, libyara/lexer.l).
"""

import re
from dataclasses import dataclass
from typing import Dict, FrozenSet, List, NamedTuple, NoReturn, Optional, Tuple, Union

from app.analysis.reconstruction import Reconstruction


class NotEarly(Exception):
    """Regula rămâne la T3; mesajul spune de ce."""


class RuleSyntaxError(ValueError):
    """Textul nu e o regulă YARA pe care să o putem despărți în părți."""


# --- Valorile exacte, ca arbori ----------------------------------------------
# Se păstrează ca arbore pentru că poziția unei citiri poate depinde de alta:
# uint32(uint32(0x3C)) citește antetul PE de unde arată antetul DOS.

@dataclass(frozen=True)
class Number:
    value: int


@dataclass(frozen=True)
class FileSize:
    pass


@dataclass(frozen=True)
class Read:
    """uint32be(offset) și celelalte: size octeți citiți de la offset."""

    offset: "Exact"
    size: int
    signed: bool
    big_endian: bool


@dataclass(frozen=True)
class Arithmetic:
    operator: str
    left: "Exact"
    right: "Exact"


Exact = Union[Number, FileSize, Read, Arithmetic]


class Count:
    """Numărul de apariții ale unui șir, eventual plus ceva exact."""


class Holds:
    """Adevărat pe reconstrucție → adevărat pe fișierul întreg."""


Kind = Union[Exact, Count, Holds]
_EXACT = (Number, FileSize, Read, Arithmetic)
_COUNT = Count()
_HOLDS = Holds()


@dataclass(frozen=True)
class Classification:
    early: bool
    reason: str = ""                    # de ce rămâne la T3; gol dacă e timpurie
    reads: Tuple[Read, ...] = ()        # citirile care trebuie verificate la T2


# --- Cuvintele ------------------------------------------------------------------

class Token(NamedTuple):
    kind: str
    text: str


# Ordinea contează: comentariile înaintea lui „/”, „..” înaintea unui număr.
_TOKEN = re.compile(
    r"""
      (?P<space>   \s+ | //[^\n]* | /\*.*?\*/ )
    | (?P<text>    "(?:\\.|[^"\\\n])*" )
    | (?P<real>    \d+\.\d+ )
    | (?P<number>  0x[0-9A-Fa-f]+ | 0o[0-7]+ | \d+(?:KB|MB)? ) (?!\w)
    | (?P<string>  \$\w*\*? )
    | (?P<count>   \#\w* )
    | (?P<detail>  [@!]\w+ )
    | (?P<name>    [A-Za-z_]\w* )
    | (?P<symbol>  \.\. | == | != | <= | >= | << | >> | [-+*\\%&|^~<>()\[\]{}:,.=!] )
    """,
    re.VERBOSE | re.DOTALL | re.ASCII,
)
# O expresie regulată începe doar după „=” sau după matches; altfel „/” nu
# înseamnă nimic în YARA. Șirurile hex încep cu „{” după „=”.
_REGEX = re.compile(r"/(?:\\.|[^/\\\n])+/[is]*", re.ASCII)
_HEX = re.compile(r"\{(?://[^\n]*|/\*.*?\*/|[^}/])*\}", re.DOTALL)
_BLANK = re.compile(r"(?:\s+|//[^\n]*|/\*.*?\*/)*", re.DOTALL)


def _tokens(text: str) -> List[Token]:
    tokens: List[Token] = []
    position = 0

    while position < len(text):
        previous = tokens[-1] if tokens else None
        if previous in (Token("symbol", "="), Token("name", "matches")):
            blank = _BLANK.match(text, position)
            position = blank.end() if blank else position
            literal = _REGEX.match(text, position)
            kind = "regex"
            if literal is None and previous == Token("symbol", "="):
                literal, kind = _HEX.match(text, position), "hex"
            if literal is not None:
                tokens.append(Token(kind, literal.group()))
                position = literal.end()
                continue

        found = _TOKEN.match(text, position)
        if found is None:
            raise RuleSyntaxError(f"caracter neașteptat la poziția {position}: {text[position:position + 20]!r}")

        if found.lastgroup != "space":
            tokens.append(Token(str(found.lastgroup), found.group()))
        position = found.end()

    return tokens


def _section(tokens: List[Token], name: str) -> Optional[int]:
    """Indexul primului cuvânt din secțiune, sau None dacă lipsește."""
    starts = [
        index + 2
        for index in range(1, len(tokens) - 1)
        if tokens[index] == Token("name", name) and tokens[index + 1] == Token("symbol", ":")
    ]
    if len(starts) > 1:
        raise RuleSyntaxError(f"secțiunea {name} apare de {len(starts)} ori")

    return starts[0] if starts else None


# --- Condiția ------------------------------------------------------------------------

_READS = {
    f"{'' if signed else 'u'}int{bits}{'be' if big_endian else ''}": (bits // 8, signed, big_endian)
    for bits in (8, 16, 32)
    for signed in (True, False)
    for big_endian in (False, True)
}

_AT_LEAST = frozenset({">", ">="})
_AT_MOST = frozenset({"<", "<="})
_EQUALITY = frozenset({"==", "!="})

# Adunarea, scăderea și înmulțirea sunt la fel în Python și în YARA cât timp
# rezultatul încape pe 64 de biți. Măștile pe biți la fel, pe valori pozitive.
_LEVELS: Tuple[FrozenSet[str], ...] = (
    frozenset({"|"}),
    frozenset({"&"}),
    frozenset({"+", "-"}),
    frozenset({"*"}),
)


class _Condition:
    """Analiză descendentă, cu precedența din grammar.y: or, and, egalitățile,
    ordinea, |, &, adunarea, înmulțirea."""

    def __init__(self, tokens: List[Token]) -> None:
        self.tokens = tokens
        self.index = 0
        self.reads: List[Read] = []

    def peek(self, ahead: int = 0) -> Token:
        index = self.index + ahead
        return self.tokens[index] if index < len(self.tokens) else Token("end", "")

    def take(self) -> Token:
        token = self.peek()
        self.index += 1
        return token

    def accept(self, text: str) -> bool:
        if self.peek().kind in ("symbol", "name") and self.peek().text == text:
            self.index += 1
            return True
        return False

    def expect(self, text: str) -> None:
        if not self.accept(text):
            self.refuse()

    def refuse(self) -> NoReturn:
        token = self.peek()
        if token.kind == "name" and token.text in ("not", "none"):
            raise NotEarly("negație")
        if token.kind == "name" and token.text == "for":
            raise NotEarly("for")
        if token.kind == "detail":
            raise NotEarly("poziția sau lungimea unei apariții")
        if token.kind == "name" and self.peek(1).text == ".":
            raise NotEarly(f"modulul {token.text}")
        raise NotEarly(f"formă nerecunoscută la {token.text or 'sfârșit'}")

    # --- booleene

    def whole(self) -> None:
        self.boolean(self.disjunction())
        if self.peek().kind != "end":
            self.refuse()

    def boolean(self, kind: Kind) -> None:
        # YARA ia un întreg drept condiție: diferit de zero înseamnă adevărat.
        # Și un Exact, și un Count rămân atunci adevărate pe fișier.
        assert isinstance(kind, (Holds, Count) + _EXACT)

    def disjunction(self) -> Kind:
        return self.chain("or", self.conjunction)

    def conjunction(self) -> Kind:
        return self.chain("and", self.equality)

    def chain(self, word, operand) -> Kind:
        kind = operand()
        while self.accept(word):
            self.boolean(kind)
            self.boolean(operand())
            kind = _HOLDS
        return kind

    def equality(self) -> Kind:
        return self.comparison(_EQUALITY, lambda: self.comparison(_AT_LEAST | _AT_MOST, self.arithmetic))

    def comparison(self, operators: FrozenSet[str], operand) -> Kind:
        left = operand()
        while self.peek().kind == "symbol" and self.peek().text in operators:
            operator = self.take().text
            right = operand()
            exact_left, exact_right = isinstance(left, _EXACT), isinstance(right, _EXACT)

            if not (
                (exact_left and exact_right)
                or (isinstance(left, Count) and exact_right and operator in _AT_LEAST)
                or (exact_left and isinstance(right, Count) and operator in _AT_MOST)
            ):
                if isinstance(left, Count) or isinstance(right, Count):
                    raise NotEarly("număr exact sau maxim de apariții")
                raise NotEarly(f"comparație cu {operator} între valori nerecunoscute")
            left = _HOLDS
        return left

    # --- întregi

    def arithmetic(self, level: int = 0) -> Kind:
        if level == len(_LEVELS):
            return self.atom()

        left = self.arithmetic(level + 1)
        while self.peek().kind == "symbol" and self.peek().text in _LEVELS[level]:
            operator = self.take().text
            right = self.arithmetic(level + 1)

            if isinstance(left, _EXACT) and isinstance(right, _EXACT):
                left = Arithmetic(operator, left, right)
            elif operator == "+" and not isinstance(left, Holds) and not isinstance(right, Holds):
                left = _COUNT       # suma a două valori care nu scad
            else:
                raise NotEarly(f"operația {operator} pe un număr de apariții")
        return left

    def exact(self) -> Exact:
        kind = self.arithmetic()
        if not isinstance(kind, _EXACT):
            raise NotEarly("poziție care depinde de apariții")
        return kind

    def number(self) -> int:
        text = self.take().text
        for suffix, factor in (("KB", 1024), ("MB", 1024 * 1024)):
            if text.endswith(suffix) and not text.startswith("0x"):
                return int(text[:-2]) * factor
        if text.startswith("0x"):
            return int(text, 16)
        if text.startswith("0o"):
            return int(text, 8)
        return int(text)

    # --- părțile

    def atom(self) -> Kind:
        token = self.peek()

        if self.accept("("):
            kind = self.disjunction()
            self.expect(")")
            return kind

        if token.kind == "number":
            if self.peek(1).text == "of":
                return self.quantified(self.number())
            if self.peek(1).text == "%" and self.peek(2).text == "of":
                percentage = self.number()
                self.take()
                return self.quantified(percentage)
            return Number(self.number())

        if token.kind == "string":
            if token.text.endswith("*") or token.text == "$":
                self.refuse()
            self.take()
            self.place()
            return _HOLDS

        if token.kind == "count":
            if token.text == "#":
                self.refuse()
            self.take()
            if self.accept("in"):
                self.interval()
            return _COUNT

        if token.kind == "name":
            if token.text in ("any", "all") and self.peek(1).text == "of":
                self.take()
                return self.quantified(1)
            if self.accept("true"):
                return _HOLDS
            if self.accept("false"):
                return _HOLDS
            if self.accept("filesize"):
                return FileSize()
            if token.text in _READS and self.peek(1).text == "(":
                return self.read()

        self.refuse()

    def quantified(self, at_least: int) -> Kind:
        """any/all/N/N% of (…): „cel puțin atâtea”."""
        if at_least < 1:
            raise NotEarly("negație")       # 0 of them = none of them
        self.expect("of")

        if not self.accept("them"):
            self.expect("(")
            while True:
                # O mulțime de reguli (any of (regula*)) nu începe cu „$”.
                if self.peek().kind != "string":
                    self.refuse()
                self.take()
                if not self.accept(","):
                    break
            self.expect(")")

        self.place()
        return _HOLDS

    def place(self) -> None:
        """at poziție, in (de la..până la), sau nimic."""
        if self.accept("at"):
            self.exact()
        elif self.accept("in"):
            self.interval()

    def interval(self) -> None:
        self.expect("(")
        self.exact()
        self.expect("..")
        self.exact()
        self.expect(")")

    def read(self) -> Kind:
        size, signed, big_endian = _READS[self.take().text]
        self.expect("(")
        offset = self.exact()
        self.expect(")")
        found = Read(offset, size, signed, big_endian)
        if found not in self.reads:
            self.reads.append(found)
        return found


def _regex_is_fullword(tokens: List[Token]) -> bool:
    """Are vreo expresie regulată din secțiunea strings modificatorul fullword?"""
    modifiers_of_regex = False

    for token in tokens:
        if token.kind != "name":
            modifiers_of_regex = token.kind == "regex"
        elif modifiers_of_regex and token.text == "fullword":
            return True

    return False


def _classify(tokens: List[Token]) -> Tuple[str, Classification]:
    """Numele și judecata unei singure reguli, de la primul cuvânt la „}”."""
    if tokens.count(Token("name", "rule")) != 1:
        raise RuleSyntaxError("textul nu e o singură regulă")

    start = tokens.index(Token("name", "rule"))
    header = {token.text for token in tokens[:start]}
    if not header <= {"private", "global"} or len(tokens) < start + 2 or tokens[start + 1].kind != "name":
        raise RuleSyntaxError("textul nu începe cu antetul unei reguli")

    name = tokens[start + 1].text
    condition = _section(tokens, "condition")
    if condition is None or tokens[-1] != Token("symbol", "}"):
        raise RuleSyntaxError(f"regula {name} nu are condiție sau nu se termină")

    if header:
        # O regulă privată nu apare în rezultat, una globală le schimbă pe toate.
        return name, Classification(False, f"regulă {' și '.join(sorted(header))}")

    strings = _section(tokens, "strings")
    if strings is not None and Token("name", "private") in tokens[strings:condition]:
        return name, Classification(False, "șir privat")
    if strings is not None and _regex_is_fullword(tokens[strings:condition]):
        return name, Classification(False, "expresie regulată cu fullword")

    parser = _Condition(tokens[condition:-1])
    try:
        parser.whole()
    except NotEarly as reason:
        return name, Classification(False, str(reason))

    return name, Classification(True, reads=tuple(parser.reads))


def classify(text: str) -> Classification:
    """Judecă o singură regulă, dată ca text: timpurie sau T3, cu motivul."""
    return _classify(_tokens(_checked_text(text)))[1]


def classify_ruleset(text: str) -> Dict[str, Classification]:
    """Judecă fiecare regulă dintr-un ruleset, după nume.

    Textul e cel din care se compilează regulile. O regulă globală le
    condiționează pe toate celelalte, și pe cele care n-o pomenesc, deci un
    ruleset care are una se refuză întreg.
    """
    tokens = _tokens(_checked_text(text))
    found: Dict[str, Classification] = {}
    index = 0

    while index < len(tokens):
        if tokens[index] == Token("name", "import"):
            index += 2
            continue

        try:
            end = tokens.index(Token("symbol", "}"), index) + 1
        except ValueError:
            raise RuleSyntaxError("ultima regulă nu se termină") from None

        if Token("name", "global") in tokens[index:index + 2]:
            raise RuleSyntaxError("rulesetul are o regulă globală")

        name, classification = _classify(tokens[index:end])
        if name in found:
            raise RuleSyntaxError(f"numele {name} apare de două ori")

        found[name] = classification
        index = end

    if not found:
        raise RuleSyntaxError("textul nu conține nicio regulă")

    return found


def _checked_text(text: str) -> str:
    if not isinstance(text, str):
        raise TypeError(f"text trebuie să fie str, nu {type(text).__name__}.")

    return text


# --- Citirile, după scanare ---------------------------------------------------

_INT64 = range(-2 ** 63, 2 ** 63)
_OPERATIONS = {
    "|": lambda left, right: left | right,
    "&": lambda left, right: left & right,
    "+": lambda left, right: left + right,
    "-": lambda left, right: left - right,
    "*": lambda left, right: left * right,
}


class _NotReceived(Exception):
    """Valoarea depinde de un octet pe care nu-l avem."""


def reads_received(classification: Classification, partial: Reconstruction) -> bool:
    """A citit condiția doar octeți primiți?

    Citirile se refac una câte una, fiindcă poziția unora iese din altele. Se
    cer toate, chiar dacă YARA, cu and și or, poate s-a oprit înaintea unora.
    """
    try:
        for read in classification.reads:
            _value(read, partial)
    except _NotReceived:
        return False

    return True


def _value(exact: Exact, partial: Reconstruction) -> Optional[int]:
    """Valoarea pe care a văzut-o YARA; None e undefined: o citire din afara
    fișierului. Și ea iese la fel pe fișierul întreg, care are aceeași mărime."""
    if isinstance(exact, Number):
        return exact.value

    if isinstance(exact, FileSize):
        return len(partial.data)

    if isinstance(exact, Arithmetic):
        left, right = _value(exact.left, partial), _value(exact.right, partial)
        if left is None or right is None:
            return None

        result = _OPERATIONS[exact.operator](left, right)
        if result not in _INT64:
            raise _NotReceived      # YARA ar da alt număr, deci ar citi altundeva
        return result

    offset = _value(exact.offset, partial)
    if offset is None or offset < 0 or offset + exact.size > len(partial.data):
        return None

    if not partial.covers(offset, offset + exact.size):
        raise _NotReceived

    content = partial.data[offset:offset + exact.size]
    return int.from_bytes(content, "big" if exact.big_endian else "little", signed=exact.signed)
