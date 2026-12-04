# PyBuilder configuration - Service 9: Security Playbook and Response Automation
# Omar Obeid
#   pyb                      -> stage sources, install dependencies, run pytest, build sdist + wheel
#   pyb clean                -> remove target/
#   pyb run_unit_tests       -> tests only
import os
import shutil

from pybuilder.core import Author, init, task, use_plugin

use_plugin("python.core")
use_plugin("python.install_dependencies")
use_plugin("python.distutils")
use_plugin("pypi:pybuilder_pytest")

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
SERVICE_MODULE = "playbooks_service"
SHARED_MODULES = ["common.py", "config.py", "database.py", "models.py", "validators.py",
                  "rate_limit.py", "service_factory.py", "notification_provider.py", "notifications_service.py", "incidents_service.py",
                  "workflow_alerts.py", "recommendations.py", "playbooks_service.py"]

name = "secir-playbooks-service"
version = "2.0.0"
summary = "Security Playbook and Response Automation Service (playbooks, actions, workflow alerts, recommendations)"
authors = [Author("Omar Obeid", "")]
license = "Educational use - EECE 435L"
url = "https://github.com/mayazeaiter37/Maya_Zeaiter-Zeinab_Harb-Omar_Obeid"
default_task = ["stage_sources", "install_dependencies", "run_unit_tests", "publish"]


@init
def set_properties(project):
    project.depends_on_requirements(os.path.join(ROOT, "requirements.txt"))
    project.build_depends_on("pytest")
    project.set_property("dir_source_main_python", "src/main/python")
    project.set_property("dir_source_pytest_python", "tests")
    project.set_property("pytest_extra_args", ["-q"])
    project.set_property("distutils_readme_description", False)
    project.set_property("distutils_classifiers", ["Programming Language :: Python :: 3",
                                                   "Framework :: Flask", "Topic :: Security"])
    project.include_file("", "schema.sql")


@task(description="Copy this service's module and the shared modules it imports into src/main/python")
def stage_sources(project, logger):
    target = project.expand_path("$dir_source_main_python")
    if os.path.isdir(target):
        shutil.rmtree(target)
    os.makedirs(target)
    for module in SHARED_MODULES + ["schema.sql"]:
        shutil.copy(os.path.join(ROOT, module), target)
    shutil.copy(os.path.join(project.basedir, "service_app.py"), target)
    logger.info("Staged %d files into %s", len(SHARED_MODULES) + 2, target)
