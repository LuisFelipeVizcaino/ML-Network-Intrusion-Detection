import pandas as pd
import numpy as np

from .inference import CARACTERISTICAS

# ==========================================
# 1. COLUMNAS CON NEGATIVOS INCOHERENTES
# ==========================================

COLUMNAS_NEGATIVAS = [
    "Flow Duration",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd Header Length",
    "Bwd Header Length",
    "min_seg_size_forward"
]

CARACTERISTICAS_SET = set(CARACTERISTICAS)

# Comprobar consistencia con el entrenamiento
columnas_incompatibles = (
    set(COLUMNAS_NEGATIVAS) - CARACTERISTICAS_SET
)

if columnas_incompatibles:
    raise RuntimeError(
        "Columnas de limpieza incompatibles con el modelo: "
        f"{sorted(columnas_incompatibles)}"
    )

# ==========================================
# 2. VALIDACION DE COLUMNAS
# ==========================================

def validar_columnas(
    columnas,
    permitir_columnas_extra=False
):

    columnas_set = set(columnas)

    faltantes = CARACTERISTICAS_SET - columnas_set

    adicionales = columnas_set - CARACTERISTICAS_SET

    if faltantes:
        raise ValueError(
            f"Caracteristicas faltantes: {sorted(faltantes)}"
        )

    if adicionales and not permitir_columnas_extra:
        raise ValueError(
            f"Caracteristicas no reconocidas: {sorted(adicionales)}"
        )


# ==========================================
# 3. PREPROCESAMIENTO DEL DATAFRAME
# ==========================================

def preparar_dataframe(
    df: pd.DataFrame,
    permitir_columnas_extra: bool = False
) -> pd.DataFrame:

    if df.empty:
        raise ValueError(
            "No se recibieron observaciones"
        )

    df = df.copy()

    # Normalizar nombres e indices
    df.columns = df.columns.str.strip()

    df = df.reset_index(drop=True)

    # Validar columnas duplicadas
    if df.columns.duplicated().any():
        raise ValueError(
            "Existen nombres de columnas duplicados"
        )

    validar_columnas(
        df.columns,
        permitir_columnas_extra
    )

    # Seleccionar las caracteristicas en su orden original
    X = df.loc[:, CARACTERISTICAS].copy()

    # Validar y convertir valores numericos
    for columna in CARACTERISTICAS:

        original = X[columna]

        convertida = pd.to_numeric(
            original,
            errors="coerce"
        )

        invalidos = (
            original.notna() & convertida.isna()
        )

        if invalidos.any():

            fila = invalidos[invalidos].index[0]

            raise ValueError(
                f"Valor no numerico en fila {fila}, "
                f"caracteristica '{columna}'"
            )

        X[columna] = convertida.astype("float64")

    # Reemplazar infinitos por NaN
    X = X.replace(
        [np.inf, -np.inf],
        np.nan
    )

    # Negativos fisicamente incoherentes
    for columna in COLUMNAS_NEGATIVAS:

        X.loc[X[columna] < 0, columna] = np.nan

    return X


# ==========================================
# 4. PREPARAR SOLICITUDES JSON
# ==========================================

def preparar_flujos(
    flujos: list[dict]
) -> pd.DataFrame:

    if not flujos:
        raise ValueError(
            "No se recibieron flujos"
        )

    flujos_normalizados = []

    for indice, flujo in enumerate(flujos):

        flujo_normalizado = {
            nombre.strip(): valor
            for nombre, valor in flujo.items()
        }

        # Detectar claves duplicadas tras normalizarlas
        if len(flujo_normalizado) != len(flujo):
            raise ValueError(
                f"Caracteristicas duplicadas en flujo {indice}"
            )

        try:

            validar_columnas(
                flujo_normalizado.keys()
            )

        except ValueError as error:

            raise ValueError(
                f"Error en el flujo {indice}: {error}"
            ) from error

        flujos_normalizados.append(
            flujo_normalizado
        )

    # Construir un unico DataFrame
    df = pd.DataFrame(
        flujos_normalizados,
        columns=CARACTERISTICAS
    )

    return preparar_dataframe(df)