// ATHENA CI/CD pipeline (declarative). Every stage mirrors a Makefile target, so a
// failing stage can be reproduced locally with the same command.
//
// Agent requirements: Docker, Python 3.12+, CMake + GCC, Node 22 (or Docker for the
// frontend stage). Credentials (Jenkins credential IDs):
//   athena-registry  - container registry login (username/password)
//   athena-nim-key   - NVIDIA NIM API key, only used by the optional live-LLM stage
pipeline {
  agent any

  options {
    timestamps()
    timeout(time: 60, unit: 'MINUTES')
    buildDiscarder(logRotator(numToKeepStr: '30'))
    disableConcurrentBuilds()
  }

  parameters {
    booleanParam(name: 'RETRAIN_MODELS', defaultValue: false,
                 description: 'Retrain the Isolation Forest and GRU before testing')
    booleanParam(name: 'LIVE_LLM_RCA', defaultValue: false,
                 description: 'Run one RCA against NVIDIA NIM (needs athena-nim-key)')
    booleanParam(name: 'DEPLOY', defaultValue: false,
                 description: 'Deploy to the staging host after a green build on main')
  }

  environment {
    REGISTRY   = 'ghcr.io/aryankhanna1409'
    IMAGE_TAG  = "${env.GIT_COMMIT?.take(12) ?: 'dev'}"
    PIP_DISABLE_PIP_VERSION_CHECK = '1'
  }

  stages {
    stage('Checkout') {
      steps { checkout scm }
    }

    stage('Build & test C library') {
      parallel {
        stage('Release build') {
          steps { sh 'make c-test' }
        }
        stage('ASan + UBSan') {
          steps { sh 'make c-test-asan' }
        }
      }
    }

    stage('Python environment') {
      steps { sh 'make py-venv' }
    }

    stage('Train ML detectors') {
      when { expression { params.RETRAIN_MODELS } }
      steps {
        sh 'backend/.venv/bin/pip install -q -r backend/requirements-ml.txt'
        sh 'make train'
        archiveArtifacts artifacts: 'backend/app/ml/models/meta.json', fingerprint: true
      }
    }

    stage('Type check') {
      steps { sh 'make py-typecheck' }
    }

    stage('Backend tests') {
      steps {
        sh 'backend/.venv/bin/python -m pytest backend/tests -q --junitxml=reports/junit-backend.xml'
      }
      post { always { junit 'reports/junit-backend.xml' } }
    }

    stage('Frontend') {
      steps { sh 'make frontend-test' }
    }

    stage('End-to-end demo') {
      steps { sh 'make demo' }
    }

    stage('Evaluation gate') {
      steps {
        sh 'make evaluate SEEDS=3'
        // Fail the build if detection, RCA or remediation quality regresses.
        sh '''backend/.venv/bin/python - <<'PY'
import json, sys
t = json.load(open("reports/evaluation.json"))["total"]
checks = {
    "detection rate >= 95%": t["detected"] >= 0.95 * t["fault_runs"],
    "RCA top-1 >= 90%": t["rca_correct"] >= 0.90 * t["fault_runs"],
    "remediations recover >= 95%": t["recovered"] >= 0.95 * max(1, t["remediated"]),
    "no false incidents on healthy runs": t["healthy_false_incidents"] == 0,
}
for name, ok in checks.items():
    print(("PASS " if ok else "FAIL ") + name)
sys.exit(0 if all(checks.values()) else 1)
PY'''
      }
      post { always { archiveArtifacts artifacts: 'docs/EVALUATION.md, reports/evaluation.json', allowEmptyArchive: true } }
    }

    stage('Live LLM RCA (NVIDIA NIM)') {
      when { expression { params.LIVE_LLM_RCA } }
      environment { NVIDIA_API_KEY = credentials('athena-nim-key') }
      steps {
        sh 'LLM_PROVIDER=nim ATHENA_RUN_LIVE_LLM_TESTS=1 backend/.venv/bin/python -m pytest backend/tests -q -k live'
      }
    }

    stage('Build images') {
      steps {
        sh 'docker build -f backend/Dockerfile -t $REGISTRY/athena-backend:$IMAGE_TAG .'
        sh 'docker build -t $REGISTRY/athena-frontend:$IMAGE_TAG frontend'
      }
    }

    stage('Container smoke test') {
      steps { sh 'make docker-smoke' }
    }

    stage('Push images') {
      when { branch 'main' }
      steps {
        withCredentials([usernamePassword(credentialsId: 'athena-registry',
                                          usernameVariable: 'REG_USER', passwordVariable: 'REG_PASS')]) {
          sh 'echo "$REG_PASS" | docker login ghcr.io -u "$REG_USER" --password-stdin'
          sh 'docker push $REGISTRY/athena-backend:$IMAGE_TAG && docker push $REGISTRY/athena-frontend:$IMAGE_TAG'
        }
      }
    }

    stage('Deploy to staging') {
      when { allOf { branch 'main'; expression { params.DEPLOY } } }
      steps {
        // Pull the tagged images and restart the Compose stack (backend, dashboard, Prometheus, Grafana).
        sh 'IMAGE_TAG=$IMAGE_TAG docker compose pull && IMAGE_TAG=$IMAGE_TAG docker compose up -d'
        sh 'scripts/docker_smoke.sh'
      }
    }
  }

  post {
    failure {
      echo 'Build failed: see the stage log above. Every stage maps to a make target for local reproduction.'
    }
    always {
      archiveArtifacts artifacts: 'reports/*.md, reports/*.html', allowEmptyArchive: true
    }
  }
}
