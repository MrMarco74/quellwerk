/*
   Gekürzte Beispiele nach signature-base (Detection Rule License 1.1),
   Autoren durch Platzhalter ersetzt.
   This rule set is used by ... (kein Regelkopf)
   rule im_Kommentar {
*/
import "pe"

rule EXPL_Log4j_CVE_2021_44228_JAVA_Exception_Dec21_1 {
   meta:
      description = "Detects exceptions found in server logs that indicate an exploitation attempt of CVE-2021-44228"
      author = "Beispiel Autor"
      reference = "https://example.org/log4shell"
      date = "2021-12-12"
      modified = "2022-03-28"
      score = 80
      license = "Detection Rule License 1.1 https://github.com/Neo23x0/signature-base/blob/master/LICENSE"
      id = "82cf337e-4ea1-559b-a7b8-512a07adf06f"
   strings:
      $xa1 = "header with value of BadAttributeValueException: "
      $sa1 = ".log4j.core.net.JndiManager.lookup(JndiManager"
   condition:
      $xa1 or $sa1
}

private rule HKTL_Beispiel_Tags : hacktool windows {
   meta:
      description = "Beispiel mit Tags \"in Anführung\""
      author = "Beispiel Autor"
      reference = "https://example.org/a"
      reference2 = "https://example.org/b"
   condition:
      uint16(0) == 0x5a4d
}

rule SUSP_Naechste_Zeile
{
   meta:
      description = "Klammer in der nächsten Zeile"
      reference = "https://example.org/advisory/CVE-2023-12345"
      date = "2023/01/05"
   condition:
      true
}

// rule Auskommentiert {

rule Doppelt {
   condition:
      false
}

rule Doppelt {
   condition:
      false
}
