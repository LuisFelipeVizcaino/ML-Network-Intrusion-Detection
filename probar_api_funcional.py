"""Pruebas HTTP del contrato de la API; no requieren el dataset original."""
import argparse
import csv
import math
from io import StringIO

import requests


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--url', default='http://127.0.0.1:8000')
    url = parser.parse_args().url.rstrip('/')

    with requests.Session() as session:
        def get(path):
            response = session.get(url + path, timeout=60)
            response.raise_for_status()
            return response.json()

        def post(path, expected=200, **kwargs):
            response = session.post(url + path, timeout=60, **kwargs)
            assert response.status_code == expected, (path, response.status_code, response.text[:500])
            return response.json() if expected == 200 else None

        def predict(flow):
            return post('/predict', json={'features': flow})

        def upload(rows):
            buffer = StringIO(newline='')
            writer = csv.DictWriter(buffer, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
            return post('/predict/csv', files={'file': ('prueba.csv', buffer.getvalue().encode('utf-8'), 'text/csv')})

        def compare(a, b):
            for result in (a, b):
                assert result['prediction'] in (0, 1)
                assert result['classification'] == {0: 'BENIGN', 1: 'ATTACK'}[result['prediction']]
                assert 0 <= result['attack_score'] <= 1
            assert a['prediction'] == b['prediction']
            assert math.isclose(a['attack_score'], b['attack_score'], rel_tol=1e-7, abs_tol=1e-9)
            assert a['model_version'] == b['model_version']

        health = get('/health')
        assert health['status'] == 'ok' and health['model_loaded'] is True
        features = get('/features')['features']
        assert len(features) == len(set(features)) == 70
        assert isinstance(get('/model-info'), dict)
        print('GET /health, /features, /model-info: CORRECTO')

        # Datos sinteticos para verificar el contrato, no la calidad del clasificador.
        base = dict.fromkeys(features, 0.0)
        missing_value = {**base, 'Flow Duration': None}
        negative = {**base, 'Flow Duration': -1.0}
        individual = [predict(flow) for flow in (base, missing_value, negative)]
        batch = post('/predict/batch', json={'flows': [{'features': f} for f in (base, missing_value, negative)]})
        assert batch['total'] == 3 and batch['benign'] + batch['attacks'] == 3
        csv_result = upload([{**f, 'Label': 'IGNORED'} for f in (base, missing_value, negative)])
        assert csv_result['total'] == 3 and csv_result['benign'] + csv_result['attacks'] == 3
        for result in (batch, csv_result):
            assert len(result['predictions']) == 3
            for expected, actual in zip(individual, result['predictions']):
                compare(expected, actual)
        compare(individual[1], individual[2])
        null_bytes = predict({**base, 'Flow Bytes/s': None})
        for value in (float('inf'), float('-inf')):
            compare(null_bytes, upload([{**base, 'Flow Bytes/s': value}])['predictions'][0])
        print('POST individual, batch y CSV; nulos, negativos, infinitos: CORRECTO')

        incomplete = base.copy()
        incomplete.pop(features[0])
        for invalid in (incomplete, {**base, 'extra': 1.0}, {**base, features[0]: 'texto'}):
            post('/predict', expected=422, json={'features': invalid})
        post('/predict/batch', expected=422, json={'flows': []})
        post('/predict/csv', expected=415, files={'file': ('archivo.txt', b'texto', 'text/plain')})
        print('Entradas invalidas y extension incorrecta: CORRECTO')
        print('PRUEBAS FUNCIONALES HTTP SUPERADAS')


if __name__ == '__main__':
    main()
