<?php
ob_start("ob_gzhandler");
header_remove("X-Powered-By");
header("Location: https://github.com/idkwhere1sthisname/revival-patcher/releases/latest");
exit;
?>