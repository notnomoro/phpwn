<?php
// lab/nolfi/index.php — same router, but nothing is included: no sink at all.
// It reproduces what an API front controller does: every query parameter is
// ignored, so the upload-progress chain has nowhere to land.
if (getenv('LAB_MODE') !== 'true') { http_response_code(403); exit('Lab only'); }
session_start();
echo "PHP " . phpversion() . " | no include() here";
