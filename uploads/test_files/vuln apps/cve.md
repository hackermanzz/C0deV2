## spip-v4.2.0.zip

POC/writeup: https://github.com/nuts7/CVE-2023-27372

git link: https://git.spip.net/spip/spip/tags?page=2 & https://github.com/spip/SPIP

trace
```
ecrire\balise\formulaire_.php 
prive\formulaires\oubli.html 
prive\formulaires\oubli.php 
prive\spip_pass.htmlprive\formulaires\login.html
```


## phpmyfaq 
- https://huntr.com/repos/thorsten/phpmyfaq/
- https://github.com/thorsten/phpMyFAQ/tags?after=development-nightly-2023-10-02

### stored xss
- https://huntr.com/bounties/5c09b32e-a041-4a1e-a277-eb3e80967df0/

Github trace
- https://github.com/thorsten/phpMyFAQ/blob/ba711fcee1b123794a30d2f36faaebea871a915c/phpmyfaq/src/phpMyFAQ/Helper/AttachmentHelper.php#L48
- https://github.com/thorsten/phpMyFAQ/blob/main/phpmyfaq/src/phpMyFAQ/Attachment/AttachmentAbstract.php#L278
- fix: https://github.com/thorsten/phpmyfaq/commit/5310cb8c37dc3a5c5aead0898690b14705c433d3

```
phpMyFAQ-development-nightly-2023-10-01/phpMyFAQ-development-nightly-2023-10-01/phpmyfaq/admin/record.edit
getFilename line 489
```

### reflected XSS
- https://huntr.com/bounties/fbfd4e84-61fb-4063-8f11-15877b8c1f6f/
- https://github.com/thorsten/phpmyfaq/commit/97e813dcd2022bd10a8770569a8b02591716365f


## pimcore

- https://huntr.com/bounties/f700bd18-1fd3-4a05-867f-07176aebc7f6/
- https://github.com/pimcore/pimcore/releases?page=8
    - https://github.com/pimcore/pimcore/archive/refs/tags/v10.3.4.zip

```
RecyclebinController

$value
107
listAction
pimcore-10.3.4/pimcore-10.3.4/bundles/AdminBundle/Controller/Admin/RecyclebinController
mysql_query
```

## ignition-2.5.1.zip

- https://stackoverflow.com/questions/77646163/identified-laravel-deserialization-remote-code-execution-cve-2021-3129-in-non
- https://nvd.nist.gov/vuln/detail/CVE-2021-3129
- https://github.com/facade/ignition
- https://www.ambionics.io/blog/laravel-debug-rce

```
MakeViewVariableOptionalSolution

file_get_contents
75

file_put_contents


```


## pluck-4.7.15.zip

- https://www.synopsys.com/blogs/software-security/a-deep-dive-on-pluck-cms-vulnerability-cve-2023-25828.html
- https://github.com/pluck-cms/pluck

```

sink: imagecreatefromjpeg 
```


## BookStack-23.10.2.zip

- https://fluidattacks.com/advisories/imagination/
- https://fluidattacks.com/blog/lfr-via-blind-ssrf-book-stack/
- https://github.com/BookStackApp/BookStack/commit/15d7161428832d2ebf12061f69fff780cdb10550
- https://github.com/BookStackApp/BookStack/issues/4681
- https://github.com/BookStackApp/BookStack/releases



## dolibarr-18.0.1.zip

- https://www.cloudsek.com/threatintelligence/cve-2023-4197-vulnerability-in-dolibarr-erp-crm-18-0-1-allows-php-code-injection
- https://github.com/Dolibarr/dolibarr/commit/0ed6a63fb06be88be5a4f8bcdee83185eee4087e
- https://starlabs.sg/advisories/23/23-4197



## Pretashop 8.0.3

- https://security.snyk.io/vuln/SNYK-PHP-PRESTASHOPPRESTASHOP-2959890
- https://security.snyk.io/vuln/SNYK-PHP-PRESTASHOPPRESTASHOP-5462004
- https://www.google.com/search?q=pretashop+sql+injection


## MelisCMS

- https://www.sonarsource.com/blog/remote-code-execution-in-melis-platform/
    - https://sonarcloud.io/project/issues?resolved=false&types=VULNERABILITY&id=SonarSourceResearch_melisplatform-blogpost&open=AYPmnZsKaFe_ACNVG-cP&_gl=1*g8vtzf*_gcl_au*MTk2MjMxNzczMS4xNzAzNDg5MTIy*_ga*MTc2NTY4OTAyNi4xNzAzNDg5MTIy*_ga_9JZ0GZ5TC6*MTcwNTcxODAzOS41LjEuMTcwNTcyMTM2OS40OS4wLjA.
- https://github.com/melisplatform/melis-cms/releases


## WonderCMS 3.1.3

- https://zetc0de.github.io/post/authenticated-rce-ssrf-wondercms/
- https://github.com/WonderCMS/wondercms/releases?page=2
    - https://github.com/WonderCMS/wondercms/archive/refs/tags/3.1.3.zip


## ImpressCMS

- https://hackerone.com/impresscms/hacktivity?type=team
- https://github.com/ImpressCMS/impresscms/releases?page=2
    - https://github.com/ImpressCMS/impresscms/releases/download/v1.4.2_bis/impresscms-1.4.2.zip


# Apps to look into

- owncloud - https://github.com/owncloud/core
- nextcloud - https://github.com/nextcloud/server
- pretashop
- chamilio lms - https://github.com/chamilo/chamilo-lms
- moodle - https://github.com/moodle/moodle

- Joomla - https://github.com/joomla/joomla-cms
- Drupal - https://github.com/drupal/core
- Wordpress plugins
- Woocommerce - https://github.com/woocommerce/woocommerce


# other test apps

- DVWA-master.zip
- OWASPWebGoatPHP-master.zip
- php-goof-main.zip
    - https://medium.com/@snyksec/vulnerability-disclosure-which-comes-first-the-security-bug-in-php-or-the-cve-680cea416b9e
    - https://adepts.of0x.cc/challenge01-php-uaf/
    - https://github.com/snyk-labs/php-goof

- https://sonarcloud.io/organizations/sonarsourceresearch/projects?languages=php
- https://www.opencve.io/cve?vendor=moodle
- https://www.cvedetails.com/product/2387/Drupal-Drupal.html?vendor_id=1367
- https://www.cvedetails.com/vulnerability-list/vendor_id-15913/Nextcloud.html

- https://labs.watchtowr.com/form-tools-we-need-to-talk-about-php/
    - https://formtools.org/download/

- chamiliolms
    - https://starlabs.sg/advisories/page/2/
    - https://github.com/chamilo/chamilo-lms/releases
    - https://github.com/andrejspuler/writeups/tree/main/chamilo-lms
        - https://github.com/chamilo/chamilo-lms/releases/tag/v1.11.14

- cacti
    - https://github.com/Cacti/cacti/releases/tag/release%2F1.2.26
    - https://github.com/Cacti/cacti/security/advisories/GHSA-6p93-p743-35gf
    - https://github.com/ariyaadinatha/cacti-cve-2022-46169-exploit

- openemr
    - https://www.google.com/search?q=openemr+cve
    - https://github.com/openemr/openemr
    - https://sonarcloud.io/project/issues?resolved=false&types=VULNERABILITY&id=SonarSourceResearch_openemr-blogpost&open=AYXtQ1vlDgoxwr2lUbcp

- piwigo
    - https://nvd.nist.gov/vuln/detail/CVE-2023-37270
    - https://github.com/Piwigo/Piwigo/security/advisories/GHSA-934w-qj9p-3qcx

- joomala cms
    - https://github.com/joomla/joomla-cms
    - https://sonarcloud.io/project/overview?id=SonarSourceResearch_joomla-blogpost

- zipping: https://0xdf.gitlab.io/2024/01/13/htb-zipping.html#shell-as-rektsu


