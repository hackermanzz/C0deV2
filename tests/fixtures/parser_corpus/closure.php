<?php
$label = 'blue';
$draw = function () use ($label) {
    return $label;
};
echo $draw();
