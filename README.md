# aws-eks-devsecops-platform


# AWS EKS DevSecOps Platform

![Python](https://img.shields.io/badge/Python-3.12-blue?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?logo=fastapi&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Multi--Stage-2496ED?logo=docker&logoColor=white)
![Kubernetes](https://img.shields.io/badge/Kubernetes-EKS-326CE5?logo=kubernetes&logoColor=white)
![Terraform](https://img.shields.io/badge/Terraform-IaC-7B42BC?logo=terraform&logoColor=white)

A production-oriented DevSecOps project built around a containerized **FastAPI** REST API with structured JSON logging, **Prometheus** observability, bcrypt password hashing, automated unit tests, and a hardened multi-stage non-root **Docker** setup—designed for deployment on **AWS EKS** with CI/CD, security scanning, and GitOps.

---

## Project Structure

```text
aws-eks-devsecops-platform/
├── application/
│   ├── main.py              # FastAPI app, DB/in-memory logic, logging & metrics
│   ├── requirements.txt     # Python dependencies
│   └── tests/
│       └── test_main.py     # Pytest unit tests
├── docker/
│   ├── Dockerfile           # Multi-stage, non-root production image
│   └── .dockerignore        # Build context exclusions
└── README.md
