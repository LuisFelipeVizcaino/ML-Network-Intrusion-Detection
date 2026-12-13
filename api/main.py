import logging
import pandas as pd

from io import BytesIO

from fastapi import (
    FastAPI,
    HTTPException,
    UploadFile,
    File,
    Request
)

from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from sklearn.utils.validation import check_is_fitted
from sklearn.exceptions import NotFittedError

from .schemas import (
    FlujoRequest,
    BatchRequest,
    PrediccionResponse,
    BatchResponse
)

from .preprocessing import (
    preparar_dataframe,
    preparar_flujos
)

from .inference import (
    pipeline,
    CARACTERISTICAS,
    VERSION_MODELO,
    realizar_predicciones,
    obtener_informacion_modelo
)

# ==========================================
# 1. CONFIGURACION
# ==========================================

app = FastAPI(
    title="ML Network Intrusion Detection",
    description=(
        "API experimental para clasificacion "
        "binaria de flujos de red"
    ),
    version=VERSION_MODELO
)

logger = logging.getLogger(__name__)

MAX_BYTES = 15 * 1024 * 1024

MAX_FILAS_CSV = 10000

# ==========================================
# 2. MANEJO DE ERRORES DE VALIDACION
# ==========================================

@app.exception_handler(RequestValidationError)

async def error_validacion(
    request: Request,
    error: RequestValidationError
):

    detalles = [
        {
            "loc": e["loc"],
            "msg": e["msg"],
            "type": e["type"]
        }
        for e in error.errors()
    ]

    return JSONResponse(
        status_code=422,
        content={"detail": detalles}
    )


# ==========================================
# 3. FUNCION AUXILIAR
# ==========================================

def construir_respuesta(predicciones):

    ataques = sum(
        prediccion["prediction"] == 1
        for prediccion in predicciones
    )

    total = len(predicciones)

    return {
        "total": total,
        "benign": total - ataques,
        "attacks": ataques,
        "predictions": predicciones
    }


# ==========================================
# 4. HEALTH CHECK
# ==========================================

@app.get("/health")

def health():

    try:

        check_is_fitted(pipeline)

    except NotFittedError as error:

        raise HTTPException(
            status_code=503,
            detail="Modelo no disponible"
        ) from error

    return {
        "status": "ok",
        "model_loaded": True,
        "model_version": VERSION_MODELO
    }


# ==========================================
# 5. INFORMACION DEL MODELO
# ==========================================

@app.get("/model-info")

def model_info():

    try:

        return obtener_informacion_modelo()

    except (OSError, ValueError) as error:

        logger.exception(
            "No se pudo recuperar la informacion del modelo"
        )

        raise HTTPException(
            status_code=503,
            detail="Informacion del modelo no disponible"
        ) from error


# ==========================================
# 6. CARACTERISTICAS REQUERIDAS
# ==========================================

@app.get("/features")

def features():

    return {
        "total": len(CARACTERISTICAS),
        "features": CARACTERISTICAS
    }


# ==========================================
# 7. PREDICCION INDIVIDUAL
# ==========================================

@app.post(
    "/predict",
    response_model=PrediccionResponse
)

def predict(solicitud: FlujoRequest):

    try:

        X = preparar_flujos(
            [solicitud.features]
        )

    except (ValueError, TypeError) as error:

        raise HTTPException(
            status_code=422,
            detail=str(error)
        ) from error

    resultados = realizar_predicciones(X)

    return resultados[0]


# ==========================================
# 8. PREDICCION POR LOTES
# ==========================================

@app.post(
    "/predict/batch",
    response_model=BatchResponse
)

def predict_batch(solicitud: BatchRequest):

    flujos = [
        flujo.features
        for flujo in solicitud.flows
    ]

    try:

        X = preparar_flujos(flujos)

    except (ValueError, TypeError) as error:

        raise HTTPException(
            status_code=422,
            detail=str(error)
        ) from error

    resultados = realizar_predicciones(X)

    return construir_respuesta(resultados)


# ==========================================
# 9. PREDICCION MEDIANTE CSV
# ==========================================

@app.post(
    "/predict/csv",
    response_model=BatchResponse
)

def predict_csv(
    file: UploadFile = File(...)
):

    # Validar extension
    if (
        not file.filename
        or not file.filename.lower().endswith(".csv")
    ):

        raise HTTPException(
            status_code=415,
            detail="Solo se permiten archivos CSV"
        )

    # Leer contenido con limite
    contenido = file.file.read(MAX_BYTES + 1)

    if len(contenido) > MAX_BYTES:

        raise HTTPException(
            status_code=413,
            detail="El archivo supera los 15 MiB permitidos"
        )

    # Cargar CSV
    try:

        df = pd.read_csv(
            BytesIO(contenido),
            nrows=MAX_FILAS_CSV + 1
        )

    except (
        pd.errors.ParserError,
        pd.errors.EmptyDataError,
        UnicodeDecodeError,
        ValueError
    ) as error:

        raise HTTPException(
            status_code=422,
            detail="El archivo CSV no es valido"
        ) from error

    # Validar cantidad de observaciones
    if df.empty:

        raise HTTPException(
            status_code=422,
            detail="El archivo no contiene observaciones"
        )

    if len(df) > MAX_FILAS_CSV:

        raise HTTPException(
            status_code=413,
            detail="Maximo 10000 flujos por archivo"
        )

    # Preparar caracteristicas
    try:

        X = preparar_dataframe(
            df,
            permitir_columnas_extra=True
        )

    except (ValueError, TypeError) as error:

        raise HTTPException(
            status_code=422,
            detail=str(error)
        ) from error

    # Realizar predicciones
    resultados = realizar_predicciones(X)

    return construir_respuesta(resultados)