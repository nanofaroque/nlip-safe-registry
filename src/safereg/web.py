"""JSON-safe validation errors without echoing rejected input values."""

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse


def install_validation_handler(app: FastAPI) -> None:
    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, error: RequestValidationError) -> JSONResponse:
        details = [{key: item[key] for key in ("type", "loc", "msg") if key in item}
                   for item in error.errors()]
        return JSONResponse(status_code=422, content={"detail": details})
