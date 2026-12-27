"""
Răspunsul 422, scris astfel încât să poată pleca întotdeauna.
=============================================================

De ce există:
    Răspunsul de validare al FastAPI repetă valoarea refuzată, în câmpul `input`,
    și numele cheii, în `loc`. Două feluri de valori se pot citi dintr-o cerere,
    dar nu se pot scrie înapoi:
    - un surogat UTF-16 nepereche ("\\ud800"), permis de JSON, dar nu de UTF-8;
    - NaN și Infinity, pe care Python le citește deși nu sunt JSON. Tot infinit
      iese și din 1e999, care e JSON valid, dar nu încape într-un float.
    Când cererea refuzată conținea una, serializarea refuzului eșua și clientul
    primea 500.

    Pentru agent diferența nu e cosmetică: 422 înseamnă „renunță la mesajul
    ăsta", iar 500 înseamnă „încearcă din nou". Un eveniment care nu va fi
    acceptat niciodată rămânea primul în coadă, iar tot ce era după el aștepta.

Ce face:
    Surogatul nepereche pleacă drept secvența JSON \\ud800, adică exact cum a
    venit. NaN și Infinity pleacă drept texte: "NaN", "Infinity", "-Infinity".
    Orice alt răspuns 422 are aceiași octeți ca înainte.
"""

import json
from typing import Any

from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse


class AlwaysWritableJSONResponse(JSONResponse):
    """JSONResponse care nu eșuează la un surogat nepereche, la NaN sau Infinity."""

    def render(self, content: Any) -> bytes:
        # parse_constant primește numele constantei, iar str îl lasă drept text.
        content = json.loads(json.dumps(content), parse_constant=str)
        # Opțiunile sunt cele din JSONResponse. backslashreplace dă, pentru un
        # surogat, tocmai forma \uXXXX pe care o folosește și JSON.
        return json.dumps(
            content,
            ensure_ascii=False,
            allow_nan=False,
            indent=None,
            separators=(",", ":"),
        ).encode("utf-8", "backslashreplace")


def install_validation_response(app: FastAPI) -> None:
    """Înlocuiește răspunsul implicit la o cerere refuzată de schemă."""

    @app.exception_handler(RequestValidationError)
    async def refuse_invalid_request(
        _: Request, error: RequestValidationError
    ) -> JSONResponse:
        return AlwaysWritableJSONResponse(
            status_code=422,
            content={"detail": jsonable_encoder(error.errors())},
        )
