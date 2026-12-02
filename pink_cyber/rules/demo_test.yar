
rule PinkCyber_Demo_Test_Marker
{
    meta:
        description = "Regra de demonstração; não representa malware real"
        confidence = "test_only"

    strings:
        $marker = "PINKCYBER_TEST_DETECTION"

    condition:
        $marker
}
