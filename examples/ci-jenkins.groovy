pipeline {
  agent any
  stages {
    stage('HeaderShield') {
      steps { sh 'pip install -e . pytest && pytest -q' }
    }
  }
}
