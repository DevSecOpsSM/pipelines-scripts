#!/usr/bin/env python3
"""
Script auxiliar para procesar múltiples reportes DevSecOps en paralelo
Genera PDFs de KICS, OWASP y otros reportes automáticamente
"""

import os
import sys
import subprocess
import json
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

class DevSecOpsReportBatch:
    def __init__(self, report_dir="devsecops-reports-output", sonar_url="http://sonarqube:9000", sonar_token="", project_key=""):
            self.report_dir = Path(report_dir)
            self.sonar_url = sonar_url
            self.sonar_token = sonar_token
            self.project_key = project_key
            self.max_workers = 4
            self.results = {}
        
    def generate_kics_pdf(self):
        """Generar PDF de KICS"""
        json_file = self.report_dir / "security" / "kics-report.json"
        pdf_file = self.report_dir / "security" / "KICS_Análisis_Seguridad_Infraestructura.pdf"
        
        if not json_file.exists() or json_file.stat().st_size == 0:
            return {"status": "skipped", "reason": "JSON no encontrado o vacío"}
        
        try:
            cmd = [
                "python3", "kics_to_pdf_report.py",
                str(json_file),
                str(pdf_file)
            ]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            
            if result.returncode == 0:
                return {
                    "status": "success",
                    "pdf": str(pdf_file),
                    "size_mb": pdf_file.stat().st_size / (1024 * 1024)
                }
            else:
                return {"status": "error", "error": result.stderr}
        except subprocess.TimeoutExpired:
            return {"status": "error", "error": "Timeout después de 5 minutos"}
        except Exception as e:
            return {"status": "error", "error": str(e)}
    
    def generate_owasp_pdf(self):
        """Generar PDF de OWASP Dependency Check"""
        json_file = self.report_dir / "dependency-check" / "dependency-check-report.json"
        pdf_file = self.report_dir / "dependency-check" / "OWASP_Análisis_Dependencias.pdf"
        
        if not json_file.exists() or json_file.stat().st_size == 0:
            return {"status": "skipped", "reason": "JSON no encontrado o vacío"}
        
        try:
            cmd = [
                "python3", "owasp_to_pdf_report.py",
                str(json_file),
                str(pdf_file)
            ]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            
            if result.returncode == 0:
                return {
                    "status": "success",
                    "pdf": str(pdf_file),
                    "size_mb": pdf_file.stat().st_size / (1024 * 1024)
                }
            else:
                return {"status": "error", "error": result.stderr}
        except subprocess.TimeoutExpired:
            return {"status": "error", "error": "Timeout después de 5 minutos"}
        except Exception as e:
            return {"status": "error", "error": str(e)}
        
    def generate_gitleaks_pdf(self):
        """Generar PDF de Gitleaks"""
        json_file = self.report_dir / "security" / "gitleaks-report.json"
        pdf_file = self.report_dir / "security" / "Gitleaks_Analisis_Secretos.pdf"
        
        if not json_file.exists() or json_file.stat().st_size == 0:
            return {"status": "skipped", "reason": "JSON no encontrado o vacío"}
        
        try:
            cmd = ["python3", "gitleaks_to_pdf_report.py", str(json_file), str(pdf_file)]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            
            if result.returncode == 0:
                return {"status": "success", "pdf": str(pdf_file), "size_mb": pdf_file.stat().st_size / (1024 * 1024)}
            else:
                error_msg = result.stderr.strip() or result.stdout.strip()
                return {"status": "error", "error": error_msg}
        except Exception as e:
            return {"status": "error", "error": str(e)}

    def generate_sonarqube_pdf(self):
        """Generar PDF de SonarQube"""
        pdf_file = self.report_dir / "sonarqube" / "SonarQube_Analisis_Calidad.pdf"
        
        if not self.sonar_token or not self.project_key:
            return {"status": "skipped", "reason": "Faltan credenciales o llaves de SonarQube"}
        
        try:
            cmd = ["python3", "sonarqube_to_pdf_report.py", self.sonar_url, self.sonar_token, self.project_key, str(pdf_file)]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            
            if result.returncode == 0:
                return {"status": "success", "pdf": str(pdf_file), "size_mb": pdf_file.stat().st_size / (1024 * 1024)}
            else:
                error_msg = result.stderr.strip() or result.stdout.strip()
                return {"status": "error", "error": error_msg}
        except Exception as e:
            return {"status": "error", "error": str(e)}
    
    def generate_summary_html(self):
        """Generar HTML de resumen"""
        summary_file = self.report_dir / "RESUMEN_ANÁLISIS.html"
        
        html_content = f"""
        <!DOCTYPE html>
        <html lang="es">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>Resumen DevSecOps</title>
            <style>
                * {{ margin: 0; padding: 0; box-sizing: border-box; }}
                body {{
                    font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                    background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                    min-height: 100vh;
                    padding: 20px;
                }}
                .container {{
                    max-width: 1200px;
                    margin: 0 auto;
                    background: white;
                    border-radius: 10px;
                    box-shadow: 0 10px 40px rgba(0,0,0,0.3);
                    overflow: hidden;
                }}
                .header {{
                    background: linear-gradient(135deg, #2c3e50 0%, #34495e 100%);
                    color: white;
                    padding: 40px;
                    text-align: center;
                }}
                .header h1 {{
                    font-size: 2.5em;
                    margin-bottom: 10px;
                }}
                .header p {{
                    font-size: 1.1em;
                    opacity: 0.9;
                }}
                .content {{
                    padding: 40px;
                }}
                .report-section {{
                    background: #f8f9fa;
                    border-left: 5px solid #667eea;
                    padding: 20px;
                    margin-bottom: 20px;
                    border-radius: 5px;
                }}
                .report-section h2 {{
                    color: #2c3e50;
                    margin-bottom: 10px;
                    display: flex;
                    align-items: center;
                    gap: 10px;
                }}
                .status-success {{
                    color: #27ae60;
                    font-weight: bold;
                }}
                .status-error {{
                    color: #e74c3c;
                    font-weight: bold;
                }}
                .status-skipped {{
                    color: #95a5a6;
                    font-weight: bold;
                }}
                .pdf-link {{
                    display: inline-block;
                    background: #667eea;
                    color: white;
                    padding: 10px 20px;
                    border-radius: 5px;
                    text-decoration: none;
                    margin-top: 10px;
                    transition: background 0.3s;
                }}
                .pdf-link:hover {{
                    background: #764ba2;
                }}
                .file-info {{
                    background: white;
                    padding: 10px;
                    border-radius: 3px;
                    margin-top: 10px;
                    font-size: 0.9em;
                }}
                .footer {{
                    text-align: center;
                    padding: 20px;
                    background: #ecf0f1;
                    color: #7f8c8d;
                    font-size: 0.9em;
                }}
                .stats {{
                    display: grid;
                    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
                    gap: 20px;
                    margin-bottom: 30px;
                }}
                .stat-card {{
                    background: white;
                    border: 2px solid #ecf0f1;
                    padding: 20px;
                    border-radius: 5px;
                    text-align: center;
                }}
                .stat-value {{
                    font-size: 2em;
                    font-weight: bold;
                    color: #667eea;
                }}
                .stat-label {{
                    color: #7f8c8d;
                    margin-top: 10px;
                }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <h1>📊 Resumen DevSecOps</h1>
                    <p>Análisis de Seguridad - {datetime.now().strftime('%d de %B de %Y a las %H:%M')}</p>
                </div>
                
                <div class="content">
                    <div class="stats">
                        <div class="stat-card">
                            <div class="stat-value">✓</div>
                            <div class="stat-label">Reportes Generados</div>
                        </div>
                        <div class="stat-card">
                            <div class="stat-value">📋</div>
                            <div class="stat-label">Análisis Completado</div>
                        </div>
                    </div>
                    
                    <div class="report-section">
                        <h2>🏗️ KICS - Análisis de Infraestructura</h2>
                        <p>Análisis de configuración de infraestructura como código (IaC)</p>
                        {self._format_result('kics')}
                    </div>
                    
                    <div class="report-section">
                        <h2>🔗 OWASP - Análisis de Dependencias</h2>
                        <p>Software Composition Analysis (SCA) de las dependencias del proyecto</p>
                        {self._format_result('owasp')}
                    </div>
                    
                    <div class="report-section">
                        <h2>🕵️‍♂️ Gitleaks - Análisis de Secretos</h2>
                        <p>Detección de credenciales y secretos expuestos en el código</p>
                        {self._format_result('gitleaks')}
                    </div>
                    
                    <div class="report-section">
                        <h2>🎯 SonarQube - Calidad de Código</h2>
                        <p>Análisis SAST, Bugs, Vulnerabilidades y Code Smells</p>
                        {self._format_result('sonarqube')}
                    </div>
                </div>
                
                <div class="footer">
                    <p>Los reportes PDF están listos para presentar al equipo de desarrollo</p>
                    <p style="margin-top: 10px;">Generado automáticamente por el pipeline DevSecOps</p>
                </div>
            </div>
        </body>
        </html>
        """
        
        with open(summary_file, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        return str(summary_file)
    
    def _format_result(self, report_type):
            """Formatear resultado para HTML mostrando la ruta del archivo"""
            result = self.results.get(report_type, {})
            status = result.get('status', 'unknown')
            
            if status == 'success':
                pdf_path = result.get('pdf', '')
                size = result.get('size_mb', 0)
                
                # Limpiamos la ruta para mostrarla de forma amigable (ej: /devsecops-reports-output/...)
                # Si la ruta empieza con '../', se la quitamos para la visualización
                display_path = str(pdf_path).replace('../', '/')
                if not display_path.startswith('/'):
                    display_path = '/' + display_path

                return f"""
                <div style="color: #27ae60; margin-top: 10px;">
                    <strong>✓ Generado exitosamente</strong>
                    <div class="file-info" style="border-left: 3px solid #27ae60; background: #f0fff4;">
                        <strong>Ubicación:</strong> <code style="color: #2c3e50;">{display_path}</code><br>
                        <strong>Tamaño:</strong> {size:.2f} MB
                    </div>
                </div>
                """
            elif status == 'skipped':
                reason = result.get('reason', 'No especificado')
                return f'<div style="color: #95a5a6; margin-top: 10px;"><strong>⊘ Omitido</strong>: {reason}</div>'
            elif status == 'error':
                error = result.get('error', 'Error desconocido')
                return f'<div style="color: #e74c3c; margin-top: 10px;"><strong>✗ Error</strong>: {error[:100]}</div>'
            else:
                return '<div style="color: #95a5a6;">Pendiente...</div>'
    
    def process_all(self):
        """Procesar todos los reportes en paralelo"""
        print(f"\n{'='*70}")
        print("  PROCESADOR DE REPORTES DevSecOps")
        print(f"{'='*70}\n")
        
        # Verificar que reportlab está instalado
        try:
            import reportlab
        except ImportError:
            print("⚠ reportlab no está instalado. Instalando...")
            subprocess.run([sys.executable, "-m", "pip", "install", "reportlab", "--quiet"])
        
        print(f"📁 Directorio de reportes: {self.report_dir}")
        print(f"⚙ Procesadores: {self.max_workers}\n")
        
        # Procesar en paralelo
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {
                executor.submit(self.generate_kics_pdf): "KICS",
                executor.submit(self.generate_owasp_pdf): "OWASP",
                executor.submit(self.generate_gitleaks_pdf): "GITLEAKS",
                executor.submit(self.generate_sonarqube_pdf): "SONARQUBE"
            }
            
            for future in as_completed(futures):
                report_name = futures[future]
                try:
                    result = future.result()
                    self.results[report_name.lower()] = result
                    
                    status = result.get('status', 'unknown')
                    if status == 'success':
                        print(f"✓ {report_name}: Generado ({result.get('size_mb', 0):.2f} MB)")
                    elif status == 'skipped':
                        print(f"⊘ {report_name}: {result.get('reason', 'Omitido')}")
                    else:
                        print(f"✗ {report_name}: Error - {result.get('error', 'Desconocido')[:50]}")
                except Exception as e:
                    print(f"✗ {report_name}: Excepción - {str(e)[:50]}")
        
        # Generar HTML de resumen
        print(f"\n📄 Generando resumen HTML...")
        summary_html = self.generate_summary_html()
        print(f"✓ Resumen generado: {summary_html}")
        
        # Resumen final
        print(f"\n{'='*70}")
        print("  PROCESO COMPLETADO")
        print(f"{'='*70}\n")
        
        print("📦 Archivos generados:\n")
        for report_type, result in self.results.items():
            if result.get('status') == 'success':
                print(f"  ✓ {result['pdf']}")
        
        print(f"\n📊 Resumen: {summary_html}")
        print(f"\n{'='*70}\n")

def main():
    report_dir = sys.argv[1] if len(sys.argv) > 1 else "devsecops-reports-output"
    sonar_url = sys.argv[2] if len(sys.argv) > 2 else "http://sonarqube:9000"
    sonar_token = sys.argv[3] if len(sys.argv) > 3 else ""
    project_key = sys.argv[4] if len(sys.argv) > 4 else ""
    
    processor = DevSecOpsReportBatch(report_dir, sonar_url, sonar_token, project_key)
    processor.process_all()

if __name__ == '__main__':
    main()