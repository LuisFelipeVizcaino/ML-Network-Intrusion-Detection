import json
import joblib
import pandas as pd

from pathlib import Path
from sklearn.utils.validation import check_is_fitted

# ==========================================
# 1. RUTAS
# ==========================================

RUTA_BASE = Path(__file__).resolve().parent.parent

RUTA_MODELO = (
    RUTA_BASE / "models" / "modelo_final_intrusion.joblib"
)

RUTA_METRICAS = (
    RUTA_BASE / "results" / "resultados_test_final.csv"
)

VERSION_MODELO = "1.0.0"

# ==========================================
# 2. CARGAR Y VALIDAR MODELO
# ==========================================

pipeline = joblib.load(RUTA_MODELO)

check_is_fitted(pipeline)

CARACTERISTICAS = pipeline.feature_names_in_.tolist()

if len(CARACTERISTICAS) != 70:
    raise RuntimeError(
        "El modelo no contiene las 70 caracteristicas esperadas"
    )

if len(set(CARACTERISTICAS)) != 70:
    raise RuntimeError(
        "El modelo contiene caracteristicas duplicadas"
    )

if "modelo" not in pipeline.named_steps:
    raise RuntimeError(
        "El Pipeline no contiene el paso 'modelo'"
    )

CLASES = pipeline.classes_.tolist()

if CLASES != [0, 1]:
    raise RuntimeError(
        "Las clases del modelo no son las esperadas"
    )

INDICE_ATAQUE = CLASES.index(1)

print("Modelo cargado correctamente", flush=True)
print(f"Caracteristicas esperadas: {len(CARACTERISTICAS)}")

# ==========================================
# 3. PREDICCIONES
# ==========================================

def realizar_predicciones(X: pd.DataFrame):

    predicciones = pipeline.predict(X)

    scores = pipeline.predict_proba(X)[:, INDICE_ATAQUE]

    resultados = []

    for prediccion, score in zip(predicciones, scores):

        resultados.append({
            "prediction": int(prediccion),

            "classification": (
                "ATTACK" if prediccion == 1 else "BENIGN"
            ),

            "attack_score": float(score),

            "model_version": VERSION_MODELO
        })

    return resultados


# ==========================================
# 4. CARGAR METRICAS
# ==========================================

def cargar_metricas():

    metricas = pd.read_csv(RUTA_METRICAS)

    if len(metricas) != 1:
        raise ValueError(
            "El archivo de metricas debe contener exactamente una fila"
        )

    # Conversion compatible con JSON:
    # NaN e infinitos se convierten en null
    registros = json.loads(
        metricas.to_json(
            orient="records",
            double_precision=15
        )
    )

    return registros[0]


# ==========================================
# 5. INFORMACION DEL MODELO
# ==========================================

def obtener_informacion_modelo():

    modelo = pipeline.named_steps["modelo"]

    return {
        "model": modelo.__class__.__name__,
        "version": VERSION_MODELO,
        "number_features": len(CARACTERISTICAS),

        "classes": {
            "0": "BENIGN",
            "1": "ATTACK"
        },

        "hyperparameters": {
            "max_depth": modelo.max_depth,
            "max_iter": modelo.max_iter,
            "learning_rate": modelo.learning_rate,
            "max_leaf_nodes": modelo.max_leaf_nodes,
            "min_samples_leaf": modelo.min_samples_leaf,
            "l2_regularization": modelo.l2_regularization,
            "class_weight": modelo.class_weight,
            "random_state": modelo.random_state
        },

        "test_metrics": cargar_metricas()
    }