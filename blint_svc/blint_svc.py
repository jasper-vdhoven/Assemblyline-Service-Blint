import json
import subprocess
from pathlib import Path
from typing import Any

from assemblyline_v4_service.common.base import ServiceBase
from assemblyline_v4_service.common.request import ServiceRequest
from assemblyline_v4_service.common.result import (
    BODY_FORMAT,
    Heuristic,
    KVSectionBody,
    Result,
    ResultMultiSection,
    ResultSection,
    TextSectionBody,
)


class Blint(ServiceBase):
    def __init__(self, config=None):
        super().__init__(config)

    def start(self):
        self.log.debug("Starting Blint service")

    def execute(self, request: ServiceRequest):
        """
        Main service body which is called by the Assemblyline Dispatcher
        when a submission is received.

        :param request: The ServiceRequest sent by the Dispatcher.
        :return: This function returns nothing as results are directly
        added to the original request if applicable.
        """
        result: Result = Result()
        findings: ResultSection | None = None
        reviews: ResultSection | None = None
        outdir: Path = Path(self.working_directory + "/Output")

        # Create the output dir which will store the blint output files
        outdir.mkdir(parents=True, exist_ok=True)

        cmd: list[str | Path] = ["blint", "-i", request.file_path, "-o", outdir]
        proc: subprocess.CompletedProcess = subprocess.run(
            cmd, capture_output=True, text=True, check=True
        )
        if proc.returncode != 0 or len(proc.stderr) != 0:
            res: ResultSection = ResultSection(
                "An error occurred running Blint on this binary:"
            )
            if len(proc.stderr) > 0:
                sub_res: ResultSection = ResultSection("Error")
                sub_res.add_line(proc.stdout)
                res.add_subsection(sub_res)
                return
        else:
            findings: ResultSection | None = self._parse_findings(
                Path(self.working_directory + "/Output/findings.json"),
                request.file_type,
            )

            reviews: ResultSection | None = self._parse_reviews(
                Path(self.working_directory + "/Output/reviews.json")
            )

            if findings:
                result.add_section(findings)
            if reviews:
                result.add_section(reviews)

        if findings or reviews:
            request.result = result
        return

    def _parse_findings(
        self, findings_json: Path, file_type: AnyStr
    ) -> ResultSection | None:
        """
        Blint produces 'findings' which are the unusual or undesired characteristics of the analysed file.
        This function parses the produced findings and returns them in a formatted ResultSection.

        :param findings_json: A Path describing the location where the findings.json output is stored.
        :param file_type: A string describing the kind of file that was analysed. This information
        is used for the severity mapping.
        :return: This function returns a ResultSection if Blint produced any findings. If there were
        no findings produced, the function returns None.
        """
        try:
            with open(findings_json, "r+") as fh:
                data: dict = json.load(fh)
                filename: str = (
                    data.get("findings", {})[0].get("filename").split("/")[-1]
                )
                findings_res = ResultSection(f"Findings for file {filename}")

                for i in data.get("findings"):
                    severity = i.get("severity")
                    heuristic = self._severity_to_heur(severity)

                    if heuristic:
                        ResultSection(
                            i["title"],
                            heuristic=heuristic,
                            body=json.dumps(
                                {
                                    "ID": i["id"],
                                    "Description": i["description"],
                                    "Severity": severity,
                                }
                            ),
                            parent=findings_res,
                            body_format=BODY_FORMAT.KEY_VALUE,
                        )

                return findings_res
        except FileNotFoundError:
            return None
        except Exception as e:
            self.log.error(f"Got exception opening findings json with Err: {e}")
            raise

    def _parse_reviews(self, review_json: Path) -> ResultSection | None:
        """
        Blint produces 'reviews' which are the capabilities of the analysed file. This function
        parses the produced reviews and returns them in a formatted ResultSection.

        :param review_json: A Path describing the location where the reviews.json output is stored.
        :return: This function returns a ResultSection if Blint produced any reviews. If there were
        no reviews produced, the function returns None.
        """
        try:
            with open(review_json, "r+") as fh:
                data: dict[str, Any] = json.load(fh)
                # the text after the last "/" should be our file name
                filename: str = (
                    data.get("reviews", {})[0].get("filename", "").split("/")[-1]
                )
                findings_res: ResultSection = ResultSection(
                    f"Review for file '{filename}'"
                )

                for i in data.get("reviews", []):
                    heuristic: Heuristic = Heuristic(5)

                    funcs: list[str] = [
                        e.get("function") for e in i.get("evidence", [])
                    ]
                    result: ResultMultiSection = ResultMultiSection(
                        title_text=i.get("summary", ""), parent=findings_res
                    )
                    result.set_heuristic(heuristic)
                    result.add_section_part(
                        KVSectionBody(ID=i.get("id"), Description=i.get("description"))
                    )
                    result.add_section_part(TextSectionBody(body="\n".join(funcs)))

                return findings_res
        except FileNotFoundError:
            return None
        except Exception as e:
            self.log.error(f"Got exception opening findings json with Err: {e}")
            raise

    def _severity_to_heur(self, severity: str) -> Heuristic | None:
        """
        This function takes a severity string produced by Blint and a file type to translate
        to an Assemblyline heuristic.

        :param severity: A severity score produced by Blint.
        :return: If the function is successful, a Heuristic is returned which matches
        the file type and severity as created by Blint. If not, None is returned.
        """

        heur: Heuristic | None = None

        self.log.debug(f"Mapping severity: {severity} to heuristic")
        match severity:
            case "medium":
                heur = Heuristic(7)
            case "high":
                heur = Heuristic(1)
            case "critical":
                heur = Heuristic(3)
            case _:
                self.log.error(f"Unknown severity type: {severity}")
        return heur
