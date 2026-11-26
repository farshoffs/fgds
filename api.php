<?php
/**
 * Pyjamas Party MySQL backend for GitHub Pages; PHP 8.0+, MySQL 8+
 * PRIVATE: config.local.php and SQL export must NOT be uploaded to GitHub.
 */
declare(strict_types=1);
date_default_timezone_set('Asia/Kuala_Lumpur');
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, max-age=0');
header('X-Content-Type-Options: nosniff');
$configPath = __DIR__ . '/config.local.php';
if (!is_file($configPath)) {
  http_response_code(503);
  echo json_encode(['ok'=>false,'error'=>'Konfigurasi MySQL belum dipasang.']);
  exit;
}
$cfg = require $configPath;
if (!is_array($cfg) || !isset($cfg['db_user'],$cfg['db_password'],$cfg['voter_hash_salt'],$cfg['admin_password_hash'])) {
  http_response_code(503);
  echo json_encode(['ok'=>false,'error'=>'Konfigurasi MySQL tidak lengkap.']);
  exit;
}
$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
$allowedOrigin = $cfg['frontend_origin'] ?? 'https://kea3123-bit.github.io';
if ($origin === $allowedOrigin) {
  header('Access-Control-Allow-Origin: ' . $allowedOrigin);
  header('Access-Control-Allow-Methods: POST, OPTIONS');
  header('Access-Control-Allow-Headers: Content-Type');
  header('Access-Control-Max-Age: 600');
  header('Vary: Origin');
} elseif ($origin !== '') {
  http_response_code(403);
  echo json_encode(['ok'=>false,'error'=>'Origin tidak dibenarkan.']);
  exit;
}
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
  http_response_code(204);
  exit;
}

final class RequestError extends RuntimeException { }
function reject(string $message): never { throw new RequestError($message); }
function db(array $c): PDO {
  if (str_starts_with((string)$c['db_user'],'CHANGE_') || str_starts_with((string)$c['db_password'],'CHANGE_')) {
    reject('Sila lengkapkan db_user dan db_password dalam config.local.php.');
  }
  $dsn = 'mysql:host=' . ($c['db_host'] ?? '127.0.0.1') . ';port=' . (int)($c['db_port'] ?? 3306)
       . ';dbname=' . ($c['db_name'] ?? 'pyjamasparty') . ';charset=utf8mb4';
  return new PDO($dsn,(string)$c['db_user'],(string)$c['db_password'],[
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_EMULATE_PREPARES => false,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
  ]);
}
function queryOne(PDO $db, string $sql, array $args=[]): ?array {
  $stmt=$db->prepare($sql); $stmt->execute($args);$v=$stmt->fetch();return $v ?: null;
}
function value(PDO $db,string $key): ?string {
  $r=queryOne($db,'SELECT `NILAI` FROM `TETAPAN` WHERE `TETAPAN`=?',[$key]);
  return $r === null ? null : (string)$r['NILAI'];
}
function isOpen(PDO $db): bool { return strtoupper((string)value($db,'voting_open'))==='TRUE'; }
function nominees(PDO $db): array {
  $rows=$db->query("SELECT `ID`,`NAMA_CALON`,`JANTINA`,`SINGKATAN` FROM `CALON` WHERE `AKTIF`='YA' AND `JANTINA` IN ('P','L') ORDER BY `NAMA_CALON`")->fetchAll();
  return array_map(static fn(array $r):array => ['id'=>(string)$r['ID'],'name'=>(string)$r['NAMA_CALON'],'gender'=>(string)$r['JANTINA'],'shortName'=>(string)$r['SINGKATAN']], $rows);
}
function hashIc(array $cfg,string $ic): string {
  return hash('sha256',$cfg['voter_hash_salt'].':pengundi:'.$ic);
}
function issueSession(PDO $db,string $role,?string $voterHash): string {
  $token=bin2hex(random_bytes(32));
  $stmt=$db->prepare('INSERT INTO `SESI` (`TOKEN_HASH`,`JENIS`,`HASH_PENGUNDI`,`TAMAT`) VALUES(?,?,?,DATE_ADD(NOW(), INTERVAL 4 HOUR))');
  $stmt->execute([hash('sha256',$token),$role,$voterHash]);
  return $token;
}
function session(PDO $db,mixed $token,string $role): array {
  if (!is_string($token)||!preg_match('/^[a-f0-9]{64}$/D',$token))reject('Sila log masuk semula.');
  $r=queryOne($db,'SELECT `HASH_PENGUNDI` FROM `SESI` WHERE `TOKEN_HASH`=? AND `JENIS`=? AND `TAMAT`>NOW()', [hash('sha256',$token),$role]);
  if (!$r)reject('Sesi telah tamat. Sila log masuk semula.');
  return $r;
}
function requireAdmin(PDO $db,mixed $token): void { session($db,$token,'admin'); }
function limitLogins(PDO $db,array $cfg,string $ic): void {
  // A school-wide shared IP will not block other users: the key is IP+attempted IC.
  $ip=(string)($_SERVER['REMOTE_ADDR']??'unknown');
  $hash=hash('sha256',$cfg['voter_hash_salt'].':attempt:'.$ip.':'.$ic);
  $stmt=$db->prepare("INSERT INTO `LOGIN_ATTEMPTS` (`KEY_HASH`,`ATTEMPTS`,`RESET_AT`) VALUES (?,1,DATE_ADD(NOW(), INTERVAL 10 MINUTE)) ON DUPLICATE KEY UPDATE `ATTEMPTS`=IF(`RESET_AT`<NOW(),1,`ATTEMPTS`+1),`RESET_AT`=IF(`RESET_AT`<NOW(),DATE_ADD(NOW(),INTERVAL 10 MINUTE),`RESET_AT`)");
  $stmt->execute([$hash]);
  $r=queryOne($db,'SELECT `ATTEMPTS` FROM `LOGIN_ATTEMPTS` WHERE `KEY_HASH`=?',[$hash]);
  if ((int)($r['ATTEMPTS']??0)>6)reject('Terlalu banyak cubaan untuk nombor ini. Cuba semula selepas 10 minit.');
}
function listRanks(PDO $db): array {
  $candidates=nominees($db);
  $counts=array_fill_keys(array_column($candidates,'id'),0);
  $rows=$db->query("SELECT `PILIHAN_ID` FROM `UNDI` WHERE `STATUS`='SAH'")->fetchAll();
  foreach ($rows as $r)foreach(explode('|',(string)$r['PILIHAN_ID']) as $id) {
    if (array_key_exists($id,$counts))$counts[$id]++;
  }
  $ranked=[];
  foreach($candidates as $c)$ranked[]=['id'=>$c['id'],'name'=>$c['name'],'gender'=>$c['gender'],'votes'=>$counts[$c['id']]];
  usort($ranked,static function($a,$b){$v=$b['votes']<=>$a['votes'];return $v?:strcoll($a['name'],$b['name']);});
  $female=array_values(array_filter($ranked,static fn($c)=>$c['gender']==='P'));
  $male=array_values(array_filter($ranked,static fn($c)=>$c['gender']==='L'));
  $total=(int)$db->query("SELECT COUNT(*) FROM `UNDI` WHERE `STATUS`='SAH'")->fetchColumn();
  return ['female'=>$female,'male'=>$male,'totalVoters'=>$total,'totalStars'=>array_sum($counts),
    'eligibleVoters'=>(int)$db->query('SELECT COUNT(*) FROM `PENGUNDI`')->fetchColumn(),
    'femaleWinners'=>7,'maleWinners'=>3,'open'=>isOpen($db)];
}
function executeMethod(PDO $db,array $cfg,string $method,array $args): array {
  switch ($method) {
    case 'getPublicData':
      if(count($args)!==0)reject('Permintaan tidak sah.');
      return ['candidates'=>nominees($db),'open'=>isOpen($db),'maxVotes'=>5,'femaleVotes'=>4,'maleVotes'=>1,'femaleWinners'=>7,'maleWinners'=>3];
    case 'loginVoter':
      if(count($args)!==1)reject('Permintaan tidak sah.');
      $ic=preg_replace('/\D/','',(string)$args[0]);
      if (!preg_match('/^\d{12}$/D',$ic))reject('Nombor kad pengenalan mesti mempunyai 12 digit.');
      if(!isOpen($db))reject('Sesi undian telah ditutup.');
      limitLogins($db,$cfg,$ic);
      $h=hashIc($cfg,$ic);
      $user=queryOne($db,'SELECT `NAMA` FROM `PENGUNDI` WHERE `HASH_PENGUNDI`=?',[$h]);
      if(!$user)reject('Nombor kad pengenalan tidak ditemui dalam senarai guru dan AKP sekolah.');
      $prior=queryOne($db,"SELECT `ID` FROM `UNDI` WHERE `HASH_PENGUNDI`=? AND `STATUS`='SAH'",[$h]);
      $token=issueSession($db,'pengundi',$h);
      return ['token'=>$token,'name'=>$user['NAMA'],'alreadyVoted'=>(bool)$prior];
    case 'castVote':
      if(count($args)!==2)reject('Permintaan tidak sah.');
      $session=session($db,$args[0],'pengundi');
      $ids=$args[1];
      if(!is_array($ids)||count($ids)!==5)reject('Anda mesti memilih tepat lima calon: 4 perempuan dan 1 lelaki.');
      $ids=array_map('strval',$ids);
      if(count(array_unique($ids))!==5)reject('Calon yang sama tidak boleh dipilih dua kali.');
      foreach($ids as $id)if(!preg_match('/^C[a-fA-F0-9]{18}$/D',$id))reject('ID calon tidak sah.');
      $db->beginTransaction();
      try {
        $h=(string)$session['HASH_PENGUNDI'];
        $voter=queryOne($db,'SELECT `HASH_PENGUNDI` FROM `PENGUNDI` WHERE `HASH_PENGUNDI`=? FOR UPDATE',[$h]);
        if(!$voter)reject('Identiti pengundi tidak ditemui.');
        if(!isOpen($db))reject('Sesi undian telah ditutup.');
        // Check gender quotas on the server using active candidate IDs from MySQL.
        // Do not trust a gender value or quota sent by the browser.
        $genders=[];
        foreach(nominees($db) as $nominee)$genders[$nominee['id']]=$nominee['gender'];
        $femaleCount=0;
        $maleCount=0;
        foreach($ids as $id){
          if(!array_key_exists($id,$genders))reject('Terdapat calon tidak sah atau tidak aktif.');
          if($genders[$id]==='P')$femaleCount++;
          elseif($genders[$id]==='L')$maleCount++;
        }
        if($femaleCount!==4 || $maleCount!==1) {
          reject('Undian mesti mengandungi tepat 4 calon perempuan dan 1 calon lelaki.');
        }
        $previous=queryOne($db,'SELECT `ID` FROM `UNDI` WHERE `HASH_PENGUNDI`=?',[$h]);
        if($previous)reject('Undian sudah direkodkan. Seorang pengundi hanya boleh mengundi sekali.');
        $insert=$db->prepare("INSERT INTO `UNDI` (`MASA`,`HASH_PENGUNDI`,`PILIHAN_ID`,`STATUS`) VALUES (NOW(6),?,?,'SAH')");
        $insert->execute([$h,implode('|',$ids)]);
        $db->prepare('DELETE FROM `SESI` WHERE `TOKEN_HASH`=?')->execute([hash('sha256',(string)$args[0])]);
        $db->commit();
        return ['ok'=>true,'message'=>'Undian anda berjaya direkodkan.'];
      } catch(Throwable $e){if($db->inTransaction())$db->rollBack();
        if($e instanceof PDOException && $e->getCode()==='23000')reject('Undian anda telah direkodkan. Hanya satu undian dibenarkan.');
        throw $e;}
    case 'adminLogin':
      if(count($args)!==1)reject('Permintaan tidak sah.');
      if(!is_string($args[0])||!password_verify($args[0],(string)$cfg['admin_password_hash']))reject('Kata laluan pentadbir tidak tepat.');
      return ['token'=>issueSession($db,'admin',null)];
    case 'adminLeaderboard':
      if(count($args)!==1)reject('Permintaan tidak sah.');
      requireAdmin($db,$args[0]);return listRanks($db);
    case 'adminSetVotingOpen':
      if(count($args)!==2||!is_bool($args[1]))reject('Permintaan tidak sah.');
      requireAdmin($db,$args[0]);
      $stmt=$db->prepare("INSERT INTO `TETAPAN` (`TETAPAN`,`NILAI`) VALUES ('voting_open',?) ON DUPLICATE KEY UPDATE `NILAI`=VALUES(`NILAI`)");
      $stmt->execute([$args[1]?'TRUE':'FALSE']);return ['open'=>$args[1]];
    case 'adminLogout':
      if(count($args)!==1)reject('Permintaan tidak sah.');
      if(is_string($args[0]))$db->prepare("DELETE FROM `SESI` WHERE `TOKEN_HASH`=? AND `JENIS`='admin'")->execute([hash('sha256',$args[0])]);
      return ['ok'=>true];
    default:reject('Fungsi tidak dibenarkan.');
  }
}
try {
  $db=db($cfg);
  if($_SERVER['REQUEST_METHOD']==='GET' && ($_GET['health']??'')==='1') {
    $db->query('SELECT 1');
    echo json_encode(['ok'=>true,'service'=>'pyjamasparty','backend'=>'mysql'],JSON_UNESCAPED_UNICODE);exit;
  }
  if($_SERVER['REQUEST_METHOD']!=='POST') {http_response_code(405);reject('Kaedah HTTP tidak dibenarkan.');}
  $raw=file_get_contents('php://input');
  if($raw===false||strlen($raw)>8192)reject('Permintaan tidak sah atau terlalu besar.');
  $data=json_decode($raw,true,32,JSON_THROW_ON_ERROR);
  if(!is_array($data)||!isset($data['method'],$data['args'])||!is_string($data['method'])||!is_array($data['args']))reject('Permintaan tidak sah.');
  $result=executeMethod($db,$cfg,$data['method'],$data['args']);
  echo json_encode(['ok'=>true,'result'=>$result],JSON_UNESCAPED_UNICODE|JSON_INVALID_UTF8_SUBSTITUTE);
} catch(RequestError $e){http_response_code(http_response_code()>=400?http_response_code():400);echo json_encode(['ok'=>false,'error'=>$e->getMessage()],JSON_UNESCAPED_UNICODE);}
catch(Throwable $e){error_log('Pyjamas MySQL backend: '.get_class($e).': '.$e->getMessage());http_response_code(500);echo json_encode(['ok'=>false,'error'=>'Ralat pelayan. Semak log PHP dan konfigurasi MySQL.']);}
