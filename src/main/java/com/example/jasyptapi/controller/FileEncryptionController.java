package com.example.jasyptapi.controller;

import java.io.IOException;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

import org.jasypt.encryption.pbe.config.SimpleStringPBEConfig;
import org.jasypt.exceptions.EncryptionOperationNotPossibleException;
import org.jasypt.intf.service.FileEncryptorService;
import org.jasypt.iv.IvGenerator;
import org.jasypt.iv.NoIvGenerator;
import org.jasypt.iv.RandomIvGenerator;
import org.jasypt.salt.RandomSaltGenerator;
import org.jasypt.salt.SaltGenerator;
import org.jasypt.salt.ZeroSaltGenerator;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@CrossOrigin
@RestController
@RequestMapping("/file")
public class FileEncryptionController {

	private static final int MAX_KEY_OBTENTION_ITERATIONS = 10000;

	private static final Set<String> ALLOWED_ALGORITHMS = Set.of(
			"PBEWITHHMACSHA1ANDAES_128", "PBEWITHHMACSHA1ANDAES_256",
			"PBEWITHHMACSHA224ANDAES_128", "PBEWITHHMACSHA224ANDAES_256",
			"PBEWITHHMACSHA256ANDAES_128", "PBEWITHHMACSHA256ANDAES_256",
			"PBEWITHHMACSHA384ANDAES_128", "PBEWITHHMACSHA384ANDAES_256",
			"PBEWITHHMACSHA512ANDAES_128", "PBEWITHHMACSHA512ANDAES_256",
			"PBEWITHMD5ANDDES", "PBEWITHMD5ANDTRIPLEDES", "PBEWITHSHA1ANDDESEDE",
			"PBEWITHSHA1ANDRC2_40", "PBEWITHSHA1ANDRC2_128",
			"PBEWITHSHA1ANDRC4_40", "PBEWITHSHA1ANDRC4_128");

	private static final Map<String, Supplier<SaltGenerator>> SALT_GENERATORS = Map.of(
			"org.jasypt.salt.RandomSaltGenerator", RandomSaltGenerator::new,
			"org.jasypt.salt.ZeroSaltGenerator", ZeroSaltGenerator::new);

	private static final Map<String, Supplier<IvGenerator>> IV_GENERATORS = Map.of(
			"org.jasypt.iv.RandomIvGenerator", RandomIvGenerator::new,
			"org.jasypt.iv.NoIvGenerator", NoIvGenerator::new);

	@PostMapping("/encrypt")
	public ResponseEntity<String> encryptFile(
			@RequestParam(required=true) MultipartFile inputFile,
			@RequestParam(required=true) String password,
			@RequestParam(defaultValue="PBEWITHHMACSHA512ANDAES_256") String algorithm,
			@RequestParam(defaultValue="1000") String keyObtentionIterations,
			@RequestParam(defaultValue="SunJCE") String providerName,
			@RequestParam(defaultValue="org.jasypt.salt.RandomSaltGenerator") String saltGeneratorClassName,
			@RequestParam(defaultValue="org.jasypt.iv.RandomIvGenerator") String ivGeneratorClassName,
			@RequestParam(defaultValue="base64") String stringOutputType,
			@RequestParam(defaultValue="ENC(") String encryptedPrefix,
			@RequestParam(defaultValue=")") String encryptedSuffix,
			@RequestParam(defaultValue="DEC(") String decryptedPrefix,
			@RequestParam(defaultValue=")") String decryptedSuffix) {

		String content = "";
		try {
			content = new String(inputFile.getBytes());
		} catch (IOException e) {
			e.printStackTrace();
			return new ResponseEntity<>("[ERROR] Couldn't read file", HttpStatus.INTERNAL_SERVER_ERROR);
		}
		FileEncryptorService fileEncryptorService = new FileEncryptorService();
		try {
			SimpleStringPBEConfig config = getPBEConfig(
					password, algorithm, keyObtentionIterations, providerName, saltGeneratorClassName, ivGeneratorClassName, stringOutputType
			);
			return new ResponseEntity<>(
					fileEncryptorService.encrypt(content, config, encryptedPrefix, encryptedSuffix, decryptedPrefix, decryptedSuffix, false),
					HttpStatus.OK);
		} catch (EncryptionOperationNotPossibleException e) {
			return new ResponseEntity<>("[ERROR] Encryption failed. EncryptionOperationNotPossibleException exception occured.", HttpStatus.BAD_REQUEST);
		} catch (IllegalArgumentException e) {
			return new ResponseEntity<>("[ERROR] " + e.getMessage(), HttpStatus.BAD_REQUEST);
		}
	}

	@PostMapping("/decrypt")
	public ResponseEntity<String> decryptFile(
			@RequestParam(required=true) MultipartFile inputFile,
			@RequestParam(required=true) String password,
			@RequestParam(defaultValue="PBEWITHHMACSHA512ANDAES_256") String algorithm,
			@RequestParam(defaultValue="1000") String keyObtentionIterations,
			@RequestParam(defaultValue="SunJCE") String providerName,
			@RequestParam(defaultValue="org.jasypt.salt.RandomSaltGenerator") String saltGeneratorClassName,
			@RequestParam(defaultValue="org.jasypt.iv.RandomIvGenerator") String ivGeneratorClassName,
			@RequestParam(defaultValue="base64") String stringOutputType,
			@RequestParam(defaultValue="ENC(") String encryptedPrefix,
			@RequestParam(defaultValue=")") String encryptedSuffix,
			@RequestParam(defaultValue="DEC(") String decryptedPrefix,
			@RequestParam(defaultValue=")") String decryptedSuffix) {

		String content = "";
		try {
			content = new String(inputFile.getBytes());
		} catch (IOException e) {
			e.printStackTrace();
			return new ResponseEntity<>("[ERROR] Couldn't read file", HttpStatus.INTERNAL_SERVER_ERROR);
		}
		FileEncryptorService fileEncryptorService = new FileEncryptorService();
		try {
			SimpleStringPBEConfig config = getPBEConfig(
					password, algorithm, keyObtentionIterations, providerName, saltGeneratorClassName, ivGeneratorClassName, stringOutputType
			);
			return new ResponseEntity<>(
					fileEncryptorService.decrypt(content, config, encryptedPrefix, encryptedSuffix, decryptedPrefix, decryptedSuffix, false),
					HttpStatus.OK);
		} catch (EncryptionOperationNotPossibleException e) {
			return new ResponseEntity<>("[ERROR] Encryption failed. EncryptionOperationNotPossibleException exception occured.", HttpStatus.BAD_REQUEST);
		} catch (IllegalArgumentException e) {
			return new ResponseEntity<>("[ERROR] " + e.getMessage(), HttpStatus.BAD_REQUEST);
		}
	}
	
	public static SimpleStringPBEConfig getPBEConfig(
			String password,
			String algorithm,
			String keyObtentionIterations,
			String providerName,
			String saltGeneratorClassName,
			String ivGeneratorClassName,
			String stringOutputType) {
        SimpleStringPBEConfig config = new SimpleStringPBEConfig();
        config.setPassword(password);
        if (!ALLOWED_ALGORITHMS.contains(algorithm.toUpperCase(Locale.ROOT))) {
            throw new IllegalArgumentException("algorithm must be one of " + ALLOWED_ALGORITHMS);
        }
        if (!"SunJCE".equals(providerName)) {
            throw new IllegalArgumentException("providerName must be SunJCE");
        }
        if (!SALT_GENERATORS.containsKey(saltGeneratorClassName)) {
            throw new IllegalArgumentException("saltGeneratorClassName must be one of " + SALT_GENERATORS.keySet());
        }
        if (!IV_GENERATORS.containsKey(ivGeneratorClassName)) {
            throw new IllegalArgumentException("ivGeneratorClassName must be one of " + IV_GENERATORS.keySet());
        }
        if (Integer.parseInt(keyObtentionIterations) > MAX_KEY_OBTENTION_ITERATIONS) {
            throw new IllegalArgumentException("keyObtentionIterations must not exceed " + MAX_KEY_OBTENTION_ITERATIONS);
        }
        config.setAlgorithm(algorithm);
        config.setKeyObtentionIterations(keyObtentionIterations);
        config.setProviderName(providerName);
        // Instantiate generators here; passing class names lets jasypt instantiate any class
        config.setSaltGenerator(SALT_GENERATORS.get(saltGeneratorClassName).get());
        config.setIvGenerator(IV_GENERATORS.get(ivGeneratorClassName).get());
        config.setStringOutputType(stringOutputType);
        return config;
    }
	
}
