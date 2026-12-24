# Known Limitations & Unresolved Unknowns

> This is an experimental pre-release.

Verification results apply only to the explicitly
documented configurations, datasets, execution paths,
and test conditions.

Full 24-hour global unique-data validation,
production deployment qualification,
and complete external-worker integration
have not been established.

No general safety certification is claimed.

## Unresolved / Unverified Items (Explicit `UNKNOWN` or `INCOMPLETE`)
- **24-Hour Global Unique-Data Soak (`GLOBAL_24H_UNIQUE_DATA_SOAK`):** NOT EXECUTED (only 15-second local smoke runs verified; 86,400s continuous unique-data soak pending).
- **Global Corpus Acquisition (`GLOBAL_CORPUS_ACQUISITION`):** NOT EXECUTED in offline environment (Wikipedia all active languages, UN 193 member states public office docs, CAD standards).
- **Unimplemented Formats (`UNSUPPORTED_FORMAT`):** `DOC`, `XLS`, `PPT`, `ODT`, `ODS`, `ODP`, `RTF`, `DWG`, `DGN`, `IFC`, `IGES`, `LandXML`. (`SVG` is explicitly forbidden by security policy.)
- **External GIS / Geodetic Dependencies (`REAL_CAD_GIS_COVERAGE`):** `GDAL/OGR` and `PROJ/EPSG` databases are not bundled and were absent on the build host.
- **Absent External Components:** `G01_FLANGE_VALIDATOR`, `G02_REAL_MEDIA_PIPELINE`, `REAL_RTSP_MEDIA_PIPELINE`, `REAL_PDF_OOXML_MLIT_COVERAGE`.
- **OS-Level Containment:** `G08_LINUX_CGROUP_KILL` and `G09_WINDOWS_JOB_OBJECT` are not yet enforced in `yr-wolverine-router`.
- **Platform Verification Bounds:** Verified on Windows (`x86_64-pc-windows-msvc`); Linux clean build was NOT executed on this Windows workstation (`Linux: UNKNOWN_NOT_EXECUTED_ON_WINDOWS_HOST`).
- **Historical Archive Seams:** `R008_BASELINE`, `ORIGINAL_HISTORICAL_WORK_ORDERS` (`R001–R010`), and `TWO_DRIFTED_R013_MARKDOWN_ORIGINALS` remain absent/drifted as disclosed in R018.
