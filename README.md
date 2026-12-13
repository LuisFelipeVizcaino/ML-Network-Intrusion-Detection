# ML Network Intrusion Detection

Prototipo experimental de clasificación binaria de flujos de red mediante Machine Learning clásico, entrenado con la captura del martes de CIC-IDS2017 y servido mediante FastAPI. Incluye un Pipeline persistido, una API REST, pruebas de inferencia y un despliegue local validado con Docker.

**Autor:** Luis Felipe Vizcaíno  
**Proyecto:** Personal e independiente  
**Estado:** modelo evaluado, API y Docker validados localmente. Dashboard pendiente.  
**Alcance:** prototipo experimental de aprendizaje autónomo; no es un IDS listo para producción.

## 1. Objetivo y enfoque

Clasificar flujos con 70 características estadísticas en `BENIGN` (0) o `ATTACK` (1). La clase positiva reúne FTP-Patator y SSH-Patator. No se clasifica el subtipo de ataque ni se inspeccionan paquetes directamente.

Se compararon Decision Tree, Random Forest e HistGradientBoosting frente a un baseline de clase mayoritaria. Se eligió HistGradientBoosting por su F1, recall, estabilidad y menor brecha de F1 entre entrenamiento y validación. Para la metodología completa, resultados históricos, código relevante y justificación de decisiones, consultar el [informe técnico](INFORME_TECNICO.md).

## 2. Datos y metodología

Fuente: [CIC-IDS2017 — Canadian Institute for Cybersecurity, UNB](https://www.unb.ca/cic/datasets/ids-2017.html). Archivo: `Tuesday-WorkingHours.pcap_ISCX.csv` (versión ISCX). El CSV original no se distribuye con el repositorio; obtenerlo de la fuente o del [espejo utilizado en el proyecto](https://huggingface.co/datasets/DarkingRayleigh/CIC-IDS2017/resolve/main/Tuesday-WorkingHours.pcap_ISCX.csv).

| Etapa | Flujos | Predictores |
|---|---:|---:|
| Original | 445.909 | 78 |
| Limpieza, siete columnas redundantes y primera deduplicación | 421.844 | 71 |
| Retirada de `Destination Port` y segunda deduplicación | 389.867 | 70 |

Distribución final: 380.715 benignos (97,65 %) y 9.152 ataques (2,35 %). Se sustituyeron infinitos y negativos incoherentes de ocho variables por `NaN`; los valores especiales negativos de otras columnas no se eliminaron indiscriminadamente. Se retiró el puerto de destino para reducir un posible atajo asociado al escenario FTP/SSH. Esto no garantiza generalización.

Se realizó una separación estratificada 80/20 (`random_state=42`), validación cruzada estratificada de siete folds y optimización con `RandomizedSearchCV` (8, 4 y 10 candidatos para Decision Tree, Random Forest e HistGradientBoosting, respectivamente). Los transformadores se ajustaron dentro del Pipeline, no sobre todo el dataset antes de la validación.

| Modelo | F1 CV inicial | F1 CV optimizado |
|---|---:|---:|
| Decision Tree | 0,995560 | 0,996993 |
| Random Forest | 0,996026 | 0,998088 |
| HistGradientBoosting | 0,998016 | **0,998635** |

Las cifras de los modelos alternativos se conservan del registro experimental previo. El archivo [resultados_optimizacion.csv](results/resultados_optimizacion.csv) contiene actualmente solo la fila del modelo elegido, no las tres búsquedas completas. El modelo final se interpretó mediante Permutation Importance sobre un fold de validación con cinco repeticiones y F1 como métrica.

## 3. Resultados del modelo

Evaluación sobre 77.974 flujos de la partición final de test:

| Métrica | Resultado |
|---|---:|
| Accuracy | 0,999962 |
| Precision (ATTACK) | 0,998908 |
| Recall (ATTACK) | 0,999454 |
| F1 (ATTACK) | 0,999181 |
| F1 macro | 0,999580 |
| Balanced accuracy | 0,999714 |
| Average precision | 0,999855 |
| ROC-AUC | 0,999995 |

| Clase real / predicción | BENIGN | ATTACK |
|---|---:|---:|
| BENIGN | 76.142 | 2 |
| ATTACK | 1 | 1.829 |

![Matriz de confusión del test final](results/matriz_confusion_final.png)

Dos falsos positivos y un falso negativo. Son resultados internos de una captura concreta, no una estimación del rendimiento en una red desconocida. Véase [Limitaciones](#10-limitaciones).

Artefactos: [métricas](results/resultados_test_final.csv), [matriz numérica](results/matriz_confusion_final.csv), [reporte por clase](results/reporte_clasificacion_final.csv), [importancias](results/importancia_caracteristicas.csv).

## 4. Arquitectura

```mermaid
flowchart TD
  A[JSON individual / JSON por lotes / CSV] --> B[FastAPI + Pydantic]
  B --> C[Validación, limpieza y orden de 70 características]
  C --> D[SimpleImputer: mediana]
  D --> E[VarianceThreshold: 0]
  E --> F[HistGradientBoostingClassifier]
  F --> G[Respuesta JSON: clase y attack_score]
```

El modelo se carga una vez por proceso. Se reutilizan los transformadores ajustados sin reentrenarlos. Las solicitudes no se deduplican: cada flujo recibe una predicción. El esquema se obtiene de `feature_names_in_`. Las 70 características son las de entrada, antes de eliminar columnas constantes en el Pipeline.

## 5. Estructura del proyecto

```text
ML-Network-Intrusion-Detection/
├── api/
│   ├── __init__.py
│   ├── inference.py
│   ├── main.py
│   ├── preprocessing.py
│   └── schemas.py
├── models/
│   └── modelo_final_intrusion.joblib
├── results/
│   ├── resultados_optimizacion.csv
│   ├── importancia_caracteristicas.csv
│   ├── matriz_confusion_final.csv
│   ├── matriz_confusion_final.png
│   ├── reporte_clasificacion_final.csv
│   └── resultados_test_final.csv
├── ML-Network-Intrusion-Detection.py
├── probar_api.py
├── probar_api_funcional.py
├── requirements.txt
├── requirements-eval.txt
├── .gitignore
├── Dockerfile
├── .dockerignore
├── README.md
└── INFORME_TECNICO.md
```

`ML-Network-Intrusion-Detection.py` reconstruye la limpieza, carga el modelo previamente optimizado, evalúa test y guarda resultados. No implementa por sí solo la búsqueda de hiperparámetros desde cero. El informe conserva los fragmentos históricos de esas etapas; el código original íntegro de las búsquedas no forma parte de los archivos confirmados del repositorio. `probar_api.py` verifica la consistencia con la referencia; `probar_api_funcional.py` comprueba los seis endpoints con datos sintéticos sin necesidad del dataset. Los scripts de consistencia y evaluación aceptan rutas por argumentos de línea de comandos.

## 6. Ejecución local

Python **3.14.4**, con las dependencias de `requirements.txt`. Desde la raíz del repositorio:

```powershell
python -m venv .venv
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
& .\.venv\Scripts\python.exe -m pip check
& .\.venv\Scripts\python.exe -m uvicorn api.main:app --host 127.0.0.1 --port 8000
```

En Linux/macOS, usar `./.venv/bin/python` en lugar de `& .\.venv\Scripts\python.exe`. No es necesario activar el entorno virtual. Para inferencia no se necesita el CSV ni ejecutar el script de evaluación. El script de evaluación requiere además Matplotlib 3.11.2, versión verificada en el entorno local de evaluación. Para instalar las dependencias de evaluación, usar `requirements-eval.txt` en lugar de `requirements.txt`.

Documentación interactiva: <http://127.0.0.1:8000/docs>.

## 7. Ejecución con Docker

Con Docker Desktop (contenedores Linux) o Docker Engine activo:

```powershell
docker build -t ml-intrusion-api:1.0.0 .
docker run -d --name intrusion-api -p 127.0.0.1:8000:8000 ml-intrusion-api:1.0.0
docker ps
docker logs intrusion-api
```

Detener primero cualquier Uvicorn local que utilice el puerto 8000. El contenedor escucha en `0.0.0.0:8000` internamente; el puerto publicado está limitado a localhost. Se utiliza `python:3.14.4-slim`, `libgomp1`, un usuario sin privilegios y una lista de inclusión en `.dockerignore`. La imagen incorpora la API, el modelo y el CSV de métricas, no el dataset ni los scripts de experimentación.

Verificación:

```powershell
docker exec intrusion-api python --version
docker exec intrusion-api python -m pip check
Invoke-RestMethod http://127.0.0.1:8000/health
```

Gestión del contenedor: `docker stop intrusion-api`, `docker start intrusion-api`, `docker rm -f intrusion-api` (elimina el contenedor; no elimina la imagen). No hace falta tener un `.venv` local para ejecutar la API en Docker. Sí se necesita un intérprete con las librerías si se ejecutan los scripts de pruebas desde el host.

Versiones principales verificadas en Windows y Linux: Python 3.14.4, scikit-learn 1.10.0, NumPy 2.5.2, pandas 3.0.5, SciPy 1.18.1, joblib 1.6.0, threadpoolctl 3.7.0, FastAPI 0.167.0, Pydantic 2.14.4, pydantic-core 2.50.5, Uvicorn 0.56.0, python-multipart 0.0.34 y requests 2.34.2. Se confirmó scikit-learn 1.10.0 en el entrenamiento original; no se ha recuperado todo el inventario de ese entorno. Las dependencias transitivas no enumeradas en `requirements.txt` son resueltas por pip.

## 8. API REST

| Método | Ruta | Función |
|---|---|---|
| GET | `/health` | Estado del modelo y versión |
| GET | `/model-info` | Hiperparámetros, clases y métricas |
| GET | `/features` | Nombres y orden de las 70 características |
| POST | `/predict` | Un flujo JSON |
| POST | `/predict/batch` | Entre 1 y 1.000 flujos JSON |
| POST | `/predict/csv` | CSV de hasta 15 MiB y 10.000 filas |

**Contrato:** JSON requiere las 70 claves en `features`; no admite claves de características adicionales, cadenas numéricas ni valores no finitos. Admite `null`. CSV permite columnas adicionales (se ignoran) y transforma infinitos en `NaN`. Ambos formatos sustituyen por nulos los negativos incoherentes de las ocho columnas definidas. El límite implementado es **15 MiB = 15.728.640 bytes** y 10.000 filas; se deben cumplir los dos. Las respuestas inválidas suelen ser 422, los límites de CSV 413 y la extensión no admitida 415. El límite del endpoint no es un límite global del cuerpo HTTP.

### Consultar los endpoints GET

```powershell
Invoke-RestMethod http://127.0.0.1:8000/health
Invoke-RestMethod http://127.0.0.1:8000/model-info
Invoke-RestMethod http://127.0.0.1:8000/features
```

### Ejemplos completos de POST

El siguiente ejemplo utiliza datos del CSV compatible para evitar un vector ficticio incompleto. Colocar el archivo localmente o indicar su ruta. Requiere pandas, NumPy y requests del entorno de pruebas. Se puede ejecutar como archivo Python independiente desde la raíz.

```python
from pathlib import Path
from io import BytesIO
import numpy as np
import pandas as pd
import requests

url = "http://127.0.0.1:8000"
r = requests.get(f"{url}/features", timeout=30)
r.raise_for_status()
features = r.json()["features"]

ruta_csv = Path("Tuesday-WorkingHours.pcap_ISCX.csv")  # ajustar ruta local
muestras = pd.read_csv(ruta_csv, nrows=3)
muestras.columns = muestras.columns.str.strip()
X = muestras.loc[:, features].replace([np.inf, -np.inf], np.nan)
flujos = X.astype(object).where(X.notna(), None).to_dict("records")

# POST /predict
r = requests.post(f"{url}/predict", json={"features": flujos[0]}, timeout=60)
r.raise_for_status()
print(r.json())

# POST /predict/batch
r = requests.post(f"{url}/predict/batch",
                  json={"flows": [{"features": f} for f in flujos]}, timeout=60)
r.raise_for_status()
print(r.json())

# POST /predict/csv — multipart/form-data
contenido = muestras.to_csv(index=False).encode("utf-8")
r = requests.post(f"{url}/predict/csv",
                  files={"file": ("muestra.csv", BytesIO(contenido), "text/csv")},
                  timeout=60)
r.raise_for_status()
print(r.json())
```

Ejemplo de respuesta individual obtenida durante las pruebas:

```json
{
  "prediction": 0,
  "classification": "BENIGN",
  "attack_score": 0.000028707950709809693,
  "model_version": "1.0.0"
}
```

Los endpoints batch y CSV devuelven `total`, `benign`, `attacks` y `predictions` (lista en el mismo orden de las observaciones). `attack_score` es la salida de `predict_proba` para la clase 1; **no es una probabilidad calibrada** ni una confirmación de intrusión.

## 9. Pruebas

### Funcionales

En Windows se probaron los seis endpoints, nueve flujos reales (3 benignos, 3 FTP-Patator y 3 SSH-Patator), equivalencia de predicciones y scores entre las tres rutas de inferencia dentro de la tolerancia, rechazo de características faltantes, adicionales, tipos incorrectos y extensión incorrecta, y tratamiento de nulos, negativos e infinitos. Las nueve clasificaciones coincidieron con la etiqueta; no son una evaluación independiente.

Para repetir una comprobación funcional, ejecutar las consultas GET y el ejemplo POST de la sección anterior con el servidor activo. Para comprobar el rechazo de entradas, añadir al ejemplo anterior:

```python
incompleto = flujos[0].copy()
incompleto.pop(features[0])
extra = {**flujos[0], "invalida": 123}
invalido = {**flujos[0], features[0]: "texto"}
for flujo in (incompleto, extra, invalido):
    r = requests.post(f"{url}/predict", json={"features": flujo}, timeout=30)
    assert r.status_code == 422, r.text
r = requests.post(f"{url}/predict/csv",
                  files={"file": ("archivo.txt", b"texto", "text/plain")}, timeout=30)
assert r.status_code == 415, r.text
```

La nueva suite independiente `probar_api_funcional.py` fue ejecutada satisfactoriamente contra Docker. Utiliza datos sintéticos, obtiene las características desde `/features`, compara los tres formatos de inferencia y verifica las respuestas 422 y 415 para entradas inválidas. No reproduce las nueve muestras reales de la prueba histórica ni mide la calidad predictiva.

```powershell
& .\.venv\Scripts\python.exe probar_api_funcional.py
```

Admite `--url` para indicar otra dirección de la API.

### Consistencia entrenamiento–inferencia

El `probar_api.py` actual reconstruye la partición de test y usa una función de limpieza de referencia separada del preprocesamiento de la API. Compara ambos DataFrames, luego las predicciones y scores directos del Pipeline de referencia frente a las respuestas HTTP de JSON batch y CSV.

Descargar por separado el CSV original (véase sección 2). Con la API local **o** el contenedor iniciado, ejecutar desde la raíz del repositorio, sustituyendo la ruta de ejemplo por la ubicación real del CSV:

```powershell
& .\.venv\Scripts\python.exe probar_api.py --dataset "ruta/al/Tuesday-WorkingHours.pcap_ISCX.csv"
```

Por defecto se utiliza el modelo publicado en `models/modelo_final_intrusion.joblib`. Opcionalmente se puede añadir `--reference-model "ruta/al/modelo_optimizado.joblib"` para comparar contra el artefacto histórico, o `--url` para modificar la dirección de la API. El modelo histórico no se distribuye. Cargar solo archivos Joblib de confianza. La prueba con el modelo publicado y las rutas parametrizadas fue superada contra Docker (82 flujos, diferencia máxima de scores 0,0 en ambos formatos); no constituye una comparación contra un artefacto independiente.

La prueba original y la repetición contra Docker superaron 82 casos: 60 flujos de test, 10 casos especiales reales y 12 controlados. Se observaron 29 filas con infinitos, 98 con negativos sujetos a limpieza y 23 con nulos en la partición de test (categorías solapables). La diferencia máxima de scores fue 0,0 para ambas rutas HTTP; la prueba tolera diferencias pequeñas (`rtol=1e-7`, `atol=1e-9`). El `assert_frame_equal` compara el preprocesamiento de referencia con el módulo local; la equivalencia del contenedor se comprueba a través de las respuestas HTTP, no inspeccionando directamente su DataFrame interno.

La prueba no mide generalización, seguridad, carga ni latencia.

### Reproducción de la evaluación final

Con el CSV original descargado, sin necesidad de iniciar la API:

```powershell
& .\.venv\Scripts\python.exe -m pip install -r requirements-eval.txt
& .\.venv\Scripts\python.exe ML-Network-Intrusion-Detection.py --dataset "ruta/al/Tuesday-WorkingHours.pcap_ISCX.csv"
```

El script carga por defecto el modelo publicado, reconstruye la partición de test y genera las métricas, matriz de confusión CSV/PNG, reporte y una copia serializada del Pipeline en `results/reproduced/` (excluido de Git). La ruta de salida puede configurarse mediante `--output-dir` y el modelo mediante `--reference-model`. No escribir en `results/` si se desean conservar las evidencias originales. El gráfico se abre al final; cerrar la ventana para finalizar el proceso. La ejecución local recuperó las métricas originales (a seis decimales) y la matriz exacta de 77.974 flujos. Esto reproduce la evaluación del modelo persistido, no el entrenamiento completo.

## 10. Limitaciones

- Una sola captura (martes de CIC-IDS2017) y solo FTP-Patator y SSH-Patator. No se evalúan otras familias ni ataques desconocidos.
- Clasificación binaria de flujos ya extraídos; no captura paquetes, no recibe PCAP ni actúa como monitor en tiempo real. No distingue FTP de SSH.
- Las 70 características corresponden a la versión ISCX utilizada. No se ha validado un extractor externo ni la equivalencia de unidades y valores especiales.
- División aleatoria dentro de la misma captura; flujos de una sesión pueden estar relacionados. Experimentos exploratorios anteriores utilizaron otras particiones; no se garantiza independencia absoluta del test respecto de todas las decisiones históricas.
- Sin validación externa ni temporal independiente. Los scores extremos y las métricas elevadas no garantizan generalización. La retirada del puerto no elimina todos los posibles atajos del escenario.
- `attack_score` no está calibrado; la ponderación de clases y el umbral predeterminado no representan necesariamente el riesgo real ni un punto de operación óptimo.
- No se han realizado pruebas de concurrencia, carga máxima, latencia, seguridad de despliegue público ni monitorización operacional. La API no incorpora autenticación ni TLS propios.
- Las pruebas de consistencia demuestran paridad en las muestras evaluadas, no equivalencia universal. Los entornos Windows y Docker se verificaron, pero falta el inventario completo del entorno original de entrenamiento.

**Este proyecto es un prototipo experimental educativo, no un IDS para producción.** No utilizar sus predicciones como única base para bloquear tráfico ni para tomar decisiones de seguridad.

## 11. Documentación y próximos pasos

Consultar [INFORME_TECNICO.md](INFORME_TECNICO.md) para la explicación del desarrollo y las evidencias. El siguiente componente previsto es una interfaz Streamlit que consulte la API por HTTP, después de publicar el repositorio. No forma parte de la versión actual.
