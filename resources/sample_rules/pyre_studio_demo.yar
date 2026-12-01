rule PyRE_Studio_Demo_Marker
{
    meta:
        description = "Harmless PyRE Studio YARA setup check"
        scope = "demo only; not a malware detection rule"

    strings:
        $marker = "PYRE_STUDIO_YARA_DEMO_MARKER"

    condition:
        $marker
}
