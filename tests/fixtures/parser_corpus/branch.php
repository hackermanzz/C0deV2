<?php
function swatch($dark) {
    if ($dark) {
        return 'navy';
    } else {
        return 'sky';
    }
}

echo swatch(true);
