"""
Răspunsul 422, scris astfel încât să poată pleca întotdeauna.
=============================================================

De ce există:
    Răspunsul de validare al FastAPI repetă valoarea refuzată, în câmpul `input`,
    și numele cheii, în `loc`. JSON permite însă surogate UTF-16 nepereche
    ("\\ud800"), care nu se pot scrie în UTF-8. Când cererea refuzată conținea
    unul, oriunde în corp, serializarea refuzului eșua și clientul primea 500.

    Pentru agent diferența nu e cosmetică: 422 înseamnă „renunță la mesajul
    ăsta", iar 500 înseamnă „încearcă din nou". Un eveniment care nu va fi
    acceptat niciodată rămânea primul în coadă, iar tot ce era după el aștepta.

Ce face:
    Surogatul nepereche pleacă drept secvența JSON \\ud800, adică exact cum a
    venit. Orice alt răspuns 422 are aceiași octeți ca înainte.
"""

import json
from typing import Any

from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse


class SurrogateSafeJSONResponse(JSONResponse):
    """JSONResponse care scrie un surogat nepereche ca secvență, nu eșuează."""

    def render(self, content: Any) -> bytes:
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
        return SurrogateSafeJSONResponse(
            status_code=422,
            content={"detail": jsonable_encoder(error.errors())},
        )
